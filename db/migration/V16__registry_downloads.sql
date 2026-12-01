-- V16 : registre de distribution signé et chaîné, liens et journal des téléchargements (Yosr Omrane).
-- PRÉREQUIS : la V15 (vocabulaire d'audit, Chaima) doit être fusionnée AVANT cette migration. Sur une base
-- persistante qui aurait déjà appliqué V16, Flyway refuserait ensuite V15 (migration « hors ordre »).
--
-- Cahier conceptuel §2.5, §4 (F3), §5.3 et §6.4 ; SR-INT-05, SR-NRP-04, SR-AUT-06, SR-AUZ-05, SR-AUZ-07,
-- SR-CON-06, SR-LOG-04. Comble la lacune temporaire de V14 : VALIDATED exige désormais une entrée de
-- registre signée par copie, et REVOKED une entrée de révocation signée.
--
--   registry_entry      registre chaîné PAR ORGANISATION, en ajout seul, écrit seulement par les
--                       fonctions tt.append_registry_* (une entrée COPY_ISSUED par copie) ;
--   registry_signature  signature Ed25519 de chaque entrée (64 octets), en ajout seul ;
--   download_link       lien de téléchargement créé par le destinataire : SHA-256 du jeton seulement,
--                       24 h au plus, nombre d'usages borné ; immuable ;
--   copy_download       journal des téléchargements réussis, en ajout seul, écrit seulement par
--                       tt.consume_download. Le quota se contrôle par comptage : aucun compteur modifiable.
--
-- ORDRE DES VERROUS (à respecter par les services, sinon interblocage possible) :
--   1. lignes métier (distribution, copie, quota, lien), prises par les déclencheurs et les fonctions ;
--   2. verrou consultatif du registre de l'organisation (tt.registry_append) ;
--   3. verrou de l'audit (tt.append_audit_event, LOCK TABLE tt.audit_event).
-- Le registre est donc toujours écrit AVANT l'événement d'audit dans une même transaction, jamais après.
--
-- Vérifié par la base : continuité de chaque chaîne, hash recalculé, instantané conforme à la copie,
-- clé de signature REGISTRY active de la même organisation et signature de 64 octets, rôles et comptes
-- actifs, hash du jeton, expiration, usages et quota comptés, états.
-- Vérifié par le service seulement : la validité cryptographique de la signature Ed25519 (PostgreSQL ne
-- sait pas la vérifier), la construction du message signé, le jeton lui-même, le SHA-256 du fichier.
-- Aucune contrainte d'audit n'est modifiée.

-- ------------------------------------------------------------------------------------- registre

-- Une copie se désigne avec son organisation et sa distribution (clés étrangères composites).
ALTER TABLE tt.distribution_copy
    ADD CONSTRAINT distribution_copy_organization_distribution_id_key UNIQUE (organization_id, distribution_id, id);

CREATE TABLE tt.registry_entry (
    organization_id uuid NOT NULL REFERENCES tt.organization,
    -- Numéro continu dans la chaîne de l'organisation, à partir de 1.
    sequence_no bigint NOT NULL CHECK (sequence_no > 0),
    recorded_at timestamptz NOT NULL,
    entry_type text NOT NULL CHECK (entry_type IN ('COPY_ISSUED', 'DISTRIBUTION_REVOKED', 'CORRECTION')),
    distribution_id uuid NOT NULL,
    -- Compte qui a provoqué l'entrée (validateur, révocateur, auteur de la correction).
    actor_id uuid NOT NULL,
    -- Instantané de la copie (COPY_ISSUED seulement), lu par la base dans la copie elle-même.
    copy_id uuid,
    recipient_id uuid,
    recipient_user_id uuid,
    dataset_id uuid,
    source_version_id uuid,
    content_sha256 bytea CHECK (octet_length(content_sha256) = 32),
    marking_key_version integer,
    scheme_version smallint,
    -- Correction (SR-NRP-04) : entrée compensatoire, rien n'est effacé.
    corrects_sequence_no bigint,
    reason_code text CHECK (reason_code IN ('ERRONEOUS_RECIPIENT', 'ERRONEOUS_HASH', 'ADMINISTRATIVE')),
    previous_hash bytea NOT NULL CHECK (octet_length(previous_hash) = 32),
    entry_hash bytea NOT NULL UNIQUE CHECK (octet_length(entry_hash) = 32),
    PRIMARY KEY (organization_id, sequence_no),
    FOREIGN KEY (organization_id, distribution_id) REFERENCES tt.distribution (organization_id, id),
    FOREIGN KEY (organization_id, actor_id) REFERENCES tt.app_user (organization_id, id),
    FOREIGN KEY (organization_id, distribution_id, copy_id)
        REFERENCES tt.distribution_copy (organization_id, distribution_id, id),
    FOREIGN KEY (organization_id, recipient_id) REFERENCES tt.recipient (organization_id, id),
    FOREIGN KEY (organization_id, recipient_user_id) REFERENCES tt.app_user (organization_id, id),
    FOREIGN KEY (organization_id, corrects_sequence_no) REFERENCES tt.registry_entry (organization_id, sequence_no),
    CHECK (entry_type <> 'COPY_ISSUED' OR num_nulls(copy_id, recipient_id, recipient_user_id, dataset_id,
        source_version_id, content_sha256, marking_key_version, scheme_version) = 0),
    CHECK (entry_type = 'COPY_ISSUED' OR num_nonnulls(copy_id, recipient_id, recipient_user_id, dataset_id,
        source_version_id, content_sha256, marking_key_version, scheme_version) = 0),
    CHECK ((entry_type = 'CORRECTION') = (corrects_sequence_no IS NOT NULL)),
    CHECK ((entry_type = 'CORRECTION') = (reason_code IS NOT NULL)),
    CHECK (corrects_sequence_no IS NULL OR corrects_sequence_no < sequence_no)
);
CREATE UNIQUE INDEX registry_one_issue_per_copy ON tt.registry_entry (copy_id) WHERE entry_type = 'COPY_ISSUED';
CREATE UNIQUE INDEX registry_one_revocation ON tt.registry_entry (distribution_id) WHERE entry_type = 'DISTRIBUTION_REVOKED';
CREATE INDEX registry_by_distribution ON tt.registry_entry (organization_id, distribution_id);

CREATE TRIGGER registry_entry_append_only BEFORE UPDATE OR DELETE OR TRUNCATE ON tt.registry_entry
    FOR EACH STATEMENT EXECUTE FUNCTION tt.reject_dataset_rewrite();

-- Contenu haché d'une entrée. Champs binaires de taille fixe ; un champ facultatif porte un octet de
-- présence (0x00 absent, 0x01 présent), comme la chaîne d'audit (V3). Le type puis le motif viennent en
-- dernier, séparés par 0x00 (aucun des deux ne contient d'octet nul).
--   "TupleTrace registry v1" 0x00 | previous_hash (32) | sequence_no (int8) | recorded_at (timestamptz_send)
--   | organisation | distribution | acteur (uuid 16 octets chacun)
--   | [copie] | [destinataire] | [compte du destinataire] | [jeu] | [version source] (uuid)
--   | [content_sha256 (32)] | [marking_key_version (int4)] | [scheme_version (int2)] | [corrects_sequence_no (int8)]
--   | entry_type (UTF-8) 0x00 | reason_code (UTF-8, vide si absent)
-- entry_hash = SHA-256(ce contenu). Le service signe « "TupleTrace registry v1" 0x00 | organisation | sequence_no
-- (int8) | entry_hash » avec la clé Ed25519 REGISTRY active de l'organisation.
CREATE FUNCTION tt.registry_entry_payload(e tt.registry_entry) RETURNS bytea
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog, pg_temp AS $$
    SELECT convert_to('TupleTrace registry v1', 'UTF8') || '\x00'::bytea
        || e.previous_hash || int8send(e.sequence_no) || timestamptz_send(e.recorded_at)
        || uuid_send(e.organization_id) || uuid_send(e.distribution_id) || uuid_send(e.actor_id)
        || coalesce('\x01'::bytea || uuid_send(e.copy_id), '\x00'::bytea)
        || coalesce('\x01'::bytea || uuid_send(e.recipient_id), '\x00'::bytea)
        || coalesce('\x01'::bytea || uuid_send(e.recipient_user_id), '\x00'::bytea)
        || coalesce('\x01'::bytea || uuid_send(e.dataset_id), '\x00'::bytea)
        || coalesce('\x01'::bytea || uuid_send(e.source_version_id), '\x00'::bytea)
        || coalesce('\x01'::bytea || e.content_sha256, '\x00'::bytea)
        || coalesce('\x01'::bytea || int4send(e.marking_key_version), '\x00'::bytea)
        || coalesce('\x01'::bytea || int2send(e.scheme_version), '\x00'::bytea)
        || coalesce('\x01'::bytea || int8send(e.corrects_sequence_no), '\x00'::bytea)
        || convert_to(e.entry_type, 'UTF8') || '\x00'::bytea || coalesce(convert_to(e.reason_code, 'UTF8'), ''::bytea)
$$;

-- Vrai si l'instantané d'une entrée COPY_ISSUED correspond toujours à la copie et à son destinataire.
CREATE FUNCTION tt.registry_copy_matches(e tt.registry_entry) RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
    SELECT EXISTS (SELECT FROM tt.distribution_copy c JOIN tt.recipient r ON r.id = c.recipient_id
                   WHERE c.id = e.copy_id AND c.organization_id = e.organization_id
                     AND c.distribution_id = e.distribution_id AND c.recipient_id = e.recipient_id
                     AND r.user_id = e.recipient_user_id AND c.dataset_id = e.dataset_id
                     AND c.source_version_id = e.source_version_id AND c.content_sha256 = e.content_sha256
                     AND c.marking_key_version = e.marking_key_version AND c.scheme_version = e.scheme_version)
$$;

-- Ajoute une entrée à la chaîne de son organisation : numéro, maillon et hash calculés par la base, sous
-- le verrou consultatif de l'organisation (étape 2 de l'ordre des verrous), détenu jusqu'au commit.
CREATE FUNCTION tt.registry_append(entry tt.registry_entry) RETURNS tt.registry_entry
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    last_no bigint;
    last_hash bytea;
BEGIN
    PERFORM pg_advisory_xact_lock(817040, hashtext(entry.organization_id::text));
    SELECT r.sequence_no, r.entry_hash INTO last_no, last_hash FROM tt.registry_entry r
     WHERE r.organization_id = entry.organization_id ORDER BY r.sequence_no DESC LIMIT 1;
    entry.sequence_no := coalesce(last_no, 0) + 1;
    entry.previous_hash := coalesce(last_hash, decode(repeat('00', 32), 'hex'));
    entry.recorded_at := clock_timestamp();
    entry.entry_hash := sha256(tt.registry_entry_payload(entry));
    INSERT INTO tt.registry_entry SELECT entry.*;
    RETURN entry;
END;
$$;

-- Inscrit une copie (validation en cours : la distribution est encore PENDING). Acteur : GESTIONNAIRE ou
-- PROPRIETAIRE actif de l'organisation.
CREATE FUNCTION tt.append_registry_copy(org uuid, target_copy uuid, actor uuid) RETURNS tt.registry_entry
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    c tt.distribution_copy;
    d tt.distribution;
    entry tt.registry_entry;
BEGIN
    IF NOT (tt.distribution_actor_ok(org, actor, 'GESTIONNAIRE') OR tt.distribution_actor_ok(org, actor, 'PROPRIETAIRE')) THEN
        RAISE EXCEPTION 'Only an active GESTIONNAIRE or PROPRIETAIRE can write the registry' USING ERRCODE = '42501';
    END IF;
    SELECT * INTO c FROM tt.distribution_copy WHERE id = target_copy AND organization_id = org;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Copy outside organization' USING ERRCODE = '23503';
    END IF;
    SELECT * INTO d FROM tt.distribution WHERE id = c.distribution_id FOR SHARE;
    IF d.state <> 'PENDING' THEN
        RAISE EXCEPTION 'A copy is registered only while its distribution is PENDING' USING ERRCODE = '23514';
    END IF;
    entry.organization_id := org;
    entry.entry_type := 'COPY_ISSUED';
    entry.distribution_id := c.distribution_id;
    entry.actor_id := actor;
    entry.copy_id := c.id;
    entry.recipient_id := c.recipient_id;
    SELECT user_id INTO entry.recipient_user_id FROM tt.recipient WHERE id = c.recipient_id;
    entry.dataset_id := c.dataset_id;
    entry.source_version_id := c.source_version_id;
    entry.content_sha256 := c.content_sha256;
    entry.marking_key_version := c.marking_key_version;
    entry.scheme_version := c.scheme_version;
    RETURN tt.registry_append(entry);
END;
$$;

-- Inscrit la révocation d'une distribution VALIDATED, avant la transition vers REVOKED. Acteur :
-- PROPRIETAIRE actif (seul rôle autorisé à révoquer, V14).
CREATE FUNCTION tt.append_registry_revocation(org uuid, target_distribution uuid, actor uuid) RETURNS tt.registry_entry
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    d tt.distribution;
    entry tt.registry_entry;
BEGIN
    IF NOT tt.distribution_actor_ok(org, actor, 'PROPRIETAIRE') THEN
        RAISE EXCEPTION 'Only an active PROPRIETAIRE can record a revocation' USING ERRCODE = '42501';
    END IF;
    SELECT * INTO d FROM tt.distribution WHERE id = target_distribution AND organization_id = org FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Distribution outside organization' USING ERRCODE = '23503';
    END IF;
    IF d.state <> 'VALIDATED' THEN
        RAISE EXCEPTION 'Only a VALIDATED distribution can be revoked' USING ERRCODE = '23514';
    END IF;
    entry.organization_id := org;
    entry.entry_type := 'DISTRIBUTION_REVOKED';
    entry.distribution_id := d.id;
    entry.actor_id := actor;
    RETURN tt.registry_append(entry);
END;
$$;

-- Entrée compensatoire (SR-NRP-04) : elle référence l'entrée corrigée, qui reste en place. Acteur :
-- PROPRIETAIRE actif.
CREATE FUNCTION tt.append_registry_correction(org uuid, corrected bigint, actor uuid, reason text)
RETURNS tt.registry_entry
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    target tt.registry_entry;
    entry tt.registry_entry;
BEGIN
    IF NOT tt.distribution_actor_ok(org, actor, 'PROPRIETAIRE') THEN
        RAISE EXCEPTION 'Only an active PROPRIETAIRE can record a correction' USING ERRCODE = '42501';
    END IF;
    SELECT * INTO target FROM tt.registry_entry WHERE organization_id = org AND sequence_no = corrected;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Corrected entry outside organization' USING ERRCODE = '23503';
    END IF;
    entry.organization_id := org;
    entry.entry_type := 'CORRECTION';
    entry.distribution_id := target.distribution_id;
    entry.actor_id := actor;
    entry.corrects_sequence_no := target.sequence_no;
    entry.reason_code := reason;
    RETURN tt.registry_append(entry);
END;
$$;

-- Recalcule la chaîne d'une organisation : NULL si elle est intacte, sinon le premier numéro en défaut
-- (rupture de numérotation ou de maillon, hash recalculé différent, instantané qui ne correspond plus à
-- la copie). Sert au contrôle de cohérence (SR-LOG-04) et avant toute association nominative.
CREATE FUNCTION tt.registry_verify(org uuid) RETURNS bigint
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    e tt.registry_entry;
    expected_no bigint := 1;
    expected_previous bytea := decode(repeat('00', 32), 'hex');
BEGIN
    FOR e IN SELECT * FROM tt.registry_entry WHERE organization_id = org ORDER BY sequence_no LOOP
        IF e.sequence_no <> expected_no OR e.previous_hash <> expected_previous
           OR e.entry_hash <> sha256(tt.registry_entry_payload(e))
           OR (e.entry_type = 'COPY_ISSUED' AND NOT tt.registry_copy_matches(e)) THEN
            RETURN e.sequence_no;
        END IF;
        expected_previous := e.entry_hash;
        expected_no := expected_no + 1;
    END LOOP;
    RETURN NULL;
END;
$$;

-- Signature Ed25519 (64 octets) d'une entrée. La base vérifie la clé ; le service vérifie la signature.
CREATE TABLE tt.registry_signature (
    organization_id uuid NOT NULL,
    sequence_no bigint NOT NULL,
    key_id uuid NOT NULL REFERENCES tt.signing_key_version (key_id),
    signature bytea NOT NULL CHECK (octet_length(signature) = 64),
    signed_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (organization_id, sequence_no),
    FOREIGN KEY (organization_id, sequence_no) REFERENCES tt.registry_entry (organization_id, sequence_no)
);

CREATE FUNCTION tt.check_registry_signature() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    -- La clé ne peut pas être retirée pendant la transaction qui l'utilise.
    PERFORM 1 FROM tt.signing_key_version
     WHERE key_id = NEW.key_id AND purpose = 'REGISTRY' AND organization_id = NEW.organization_id
       AND status = 'ACTIVE' FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Registry signatures need the active REGISTRY key of the organization' USING ERRCODE = '23514';
    END IF;
    NEW.signed_at := statement_timestamp();
    RETURN NEW;
END;
$$;

CREATE TRIGGER registry_signature_check BEFORE INSERT ON tt.registry_signature
    FOR EACH ROW EXECUTE FUNCTION tt.check_registry_signature();
CREATE TRIGGER registry_signature_append_only BEFORE UPDATE OR DELETE OR TRUNCATE ON tt.registry_signature
    FOR EACH STATEMENT EXECUTE FUNCTION tt.reject_dataset_rewrite();

-- Vrai si l'entrée existe et porte une signature.
CREATE FUNCTION tt.registry_entry_signed(org uuid, entry_no bigint) RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
    SELECT EXISTS (SELECT FROM tt.registry_signature WHERE organization_id = org AND sequence_no = entry_no)
$$;

-- Remplace la version de V14 : VALIDATED exige en plus, pour chaque copie, une entrée COPY_ISSUED signée
-- dont l'instantané correspond toujours à la copie.
CREATE OR REPLACE FUNCTION tt.check_distribution_publishable(target_distribution uuid) RETURNS void
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF NOT EXISTS (SELECT FROM tt.distribution_recipient WHERE distribution_id = target_distribution) THEN
        RAISE EXCEPTION 'A distribution needs at least one recipient' USING ERRCODE = '23514';
    END IF;
    IF EXISTS (SELECT FROM tt.distribution_recipient p
               WHERE p.distribution_id = target_distribution
                 AND NOT EXISTS (SELECT FROM tt.distribution_copy c
                                 WHERE c.distribution_id = p.distribution_id AND c.recipient_id = p.recipient_id)) THEN
        RAISE EXCEPTION 'Every recipient needs its copy before validation' USING ERRCODE = '23514';
    END IF;
    IF EXISTS (SELECT FROM tt.distribution_copy c
               WHERE c.distribution_id = target_distribution
                 AND NOT EXISTS (SELECT FROM tt.registry_entry e
                                 WHERE e.entry_type = 'COPY_ISSUED' AND e.copy_id = c.id
                                   AND tt.registry_entry_signed(e.organization_id, e.sequence_no)
                                   AND tt.registry_copy_matches(e))) THEN
        RAISE EXCEPTION 'Every copy needs a signed registry entry before validation' USING ERRCODE = '23514';
    END IF;
END;
$$;

-- Conditions pour révoquer (VALIDATED -> REVOKED) : une entrée DISTRIBUTION_REVOKED signée existe.
CREATE FUNCTION tt.check_distribution_revocable(target_distribution uuid) RETURNS void
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF NOT EXISTS (SELECT FROM tt.registry_entry e
                   WHERE e.entry_type = 'DISTRIBUTION_REVOKED' AND e.distribution_id = target_distribution
                     AND tt.registry_entry_signed(e.organization_id, e.sequence_no)) THEN
        RAISE EXCEPTION 'A revocation needs a signed registry entry' USING ERRCODE = '23514';
    END IF;
END;
$$;

-- Remplace la version de V14 : identique, plus l'appel à tt.check_distribution_revocable avant REVOKED.
CREATE OR REPLACE FUNCTION tt.guard_distribution_update() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF (NEW.id, NEW.organization_id, NEW.dataset_id, NEW.version_id, NEW.prepared_by, NEW.prepared_at)
       IS DISTINCT FROM (OLD.id, OLD.organization_id, OLD.dataset_id, OLD.version_id, OLD.prepared_by, OLD.prepared_at) THEN
        RAISE EXCEPTION 'Only the state of a distribution can change' USING ERRCODE = '55000';
    END IF;
    IF OLD.state = 'PENDING' AND NEW.state = 'VALIDATED' THEN
        IF NEW.validated_by IS NULL OR NEW.validated_by = OLD.prepared_by THEN
            RAISE EXCEPTION 'The validator must differ from the preparer' USING ERRCODE = '23514';
        END IF;
        IF NEW.ended_by IS NOT NULL OR NEW.failure_code IS NOT NULL THEN
            RAISE EXCEPTION 'Distribution state transition refused' USING ERRCODE = '23514';
        END IF;
        IF NOT tt.distribution_actor_ok(NEW.organization_id, NEW.validated_by, 'PROPRIETAIRE') THEN
            RAISE EXCEPTION 'The validator must be an active PROPRIETAIRE' USING ERRCODE = '42501';
        END IF;
        PERFORM tt.check_distribution_publishable(NEW.id);
        NEW.validated_at := statement_timestamp();
    ELSIF OLD.state = 'PENDING' AND NEW.state = 'FAILED' THEN
        IF NEW.validated_by IS NOT NULL THEN
            RAISE EXCEPTION 'Distribution state transition refused' USING ERRCODE = '23514';
        END IF;
        IF EXISTS (SELECT FROM tt.distribution_copy WHERE distribution_id = NEW.id) THEN
            RAISE EXCEPTION 'A distribution with copies cannot fail' USING ERRCODE = '23514';
        END IF;
        IF NEW.ended_by IS NOT NULL
           AND NOT tt.distribution_actor_ok(NEW.organization_id, NEW.ended_by, 'GESTIONNAIRE')
           AND NOT tt.distribution_actor_ok(NEW.organization_id, NEW.ended_by, 'PROPRIETAIRE') THEN
            RAISE EXCEPTION 'Only an active GESTIONNAIRE or PROPRIETAIRE can cancel' USING ERRCODE = '42501';
        END IF;
        NEW.ended_at := statement_timestamp();
    ELSIF OLD.state = 'VALIDATED' AND NEW.state = 'REVOKED' THEN
        IF (NEW.validated_by, NEW.validated_at, NEW.failure_code)
           IS DISTINCT FROM (OLD.validated_by, OLD.validated_at, NULL::text) THEN
            RAISE EXCEPTION 'Only the state of a distribution can change' USING ERRCODE = '55000';
        END IF;
        IF NEW.ended_by IS NULL OR NOT tt.distribution_actor_ok(NEW.organization_id, NEW.ended_by, 'PROPRIETAIRE') THEN
            RAISE EXCEPTION 'Only an active PROPRIETAIRE can revoke' USING ERRCODE = '42501';
        END IF;
        PERFORM tt.check_distribution_revocable(NEW.id);
        NEW.ended_at := statement_timestamp();
    ELSE
        RAISE EXCEPTION 'Distribution state transition refused' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;

-- ------------------------------------------------------------------------------- téléchargements

-- Lien créé par le destinataire lui-même. Jamais le jeton : seulement son SHA-256 (le jeton circule dans
-- l'en-tête X-Download-Token, jamais dans une URL). Immuable : ses usages sont comptés dans copy_download.
CREATE TABLE tt.download_link (
    id uuid PRIMARY KEY,
    organization_id uuid NOT NULL,
    distribution_id uuid NOT NULL,
    copy_id uuid NOT NULL,
    created_by uuid NOT NULL,
    token_sha256 bytea NOT NULL UNIQUE CHECK (octet_length(token_sha256) = 32),
    max_uses smallint NOT NULL CHECK (max_uses BETWEEN 1 AND 10),
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    expires_at timestamptz NOT NULL,
    UNIQUE (organization_id, copy_id, id),
    FOREIGN KEY (organization_id, distribution_id, copy_id)
        REFERENCES tt.distribution_copy (organization_id, distribution_id, id),
    FOREIGN KEY (organization_id, created_by) REFERENCES tt.app_user (organization_id, id),
    -- Expiration de 24 h au plus (SR-AUT-06).
    CHECK (expires_at > created_at AND expires_at <= created_at + interval '24 hours')
);
CREATE INDEX download_link_by_copy ON tt.download_link (copy_id, expires_at);

-- Journal des téléchargements réussis, écrit seulement par tt.consume_download.
CREATE TABLE tt.copy_download (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id uuid NOT NULL,
    copy_id uuid NOT NULL,
    link_id uuid NOT NULL,
    user_id uuid NOT NULL,
    correlation_id uuid NOT NULL,
    downloaded_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    FOREIGN KEY (organization_id, copy_id, link_id) REFERENCES tt.download_link (organization_id, copy_id, id),
    FOREIGN KEY (organization_id, user_id) REFERENCES tt.app_user (organization_id, id)
);
CREATE INDEX copy_download_by_copy ON tt.copy_download (copy_id);
CREATE INDEX copy_download_by_link ON tt.copy_download (link_id);

CREATE TRIGGER download_link_append_only BEFORE UPDATE OR DELETE OR TRUNCATE ON tt.download_link
    FOR EACH STATEMENT EXECUTE FUNCTION tt.reject_dataset_rewrite();
CREATE TRIGGER copy_download_append_only BEFORE UPDATE OR DELETE OR TRUNCATE ON tt.copy_download
    FOR EACH STATEMENT EXECUTE FUNCTION tt.reject_dataset_rewrite();

-- Usages réservés d'une copie : max_uses de ses liens encore valides, plus les téléchargements faits par
-- ses liens expirés (ceux des liens valides sont déjà compris dans leur max_uses).
CREATE FUNCTION tt.download_reserved_uses(target_copy uuid) RETURNS bigint
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
    SELECT coalesce((SELECT sum(max_uses) FROM tt.download_link
                     WHERE copy_id = target_copy AND expires_at > statement_timestamp()), 0)
         + (SELECT count(*) FROM tt.copy_download d JOIN tt.download_link l ON l.id = d.link_id
            WHERE d.copy_id = target_copy AND l.expires_at <= statement_timestamp())
$$;

CREATE FUNCTION tt.check_download_link() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    c tt.distribution_copy;
    d tt.distribution;
    r tt.recipient;
    allowed smallint;
BEGIN
    NEW.created_at := statement_timestamp();
    SELECT * INTO c FROM tt.distribution_copy
     WHERE id = NEW.copy_id AND organization_id = NEW.organization_id AND distribution_id = NEW.distribution_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Copy outside organization' USING ERRCODE = '23503';
    END IF;
    SELECT * INTO d FROM tt.distribution WHERE id = c.distribution_id FOR SHARE;
    IF d.state <> 'VALIDATED' THEN
        RAISE EXCEPTION 'Links exist only for a VALIDATED distribution' USING ERRCODE = '23514';
    END IF;
    SELECT * INTO r FROM tt.recipient WHERE id = c.recipient_id FOR SHARE;
    IF r.status <> 'ACTIVE' OR r.valid_until <= statement_timestamp() THEN
        RAISE EXCEPTION 'Recipient revoked or expired' USING ERRCODE = '23514';
    END IF;
    -- Le destinataire crée son propre lien.
    IF NEW.created_by <> r.user_id OR NOT tt.distribution_actor_ok(NEW.organization_id, NEW.created_by, 'DESTINATAIRE') THEN
        RAISE EXCEPTION 'Only the active recipient account creates its link' USING ERRCODE = '42501';
    END IF;
    -- Verrou du quota de la copie (même ordre que tt.consume_download).
    SELECT quota INTO allowed FROM tt.distribution_recipient
     WHERE distribution_id = c.distribution_id AND recipient_id = c.recipient_id FOR UPDATE;
    IF tt.download_reserved_uses(c.id) + NEW.max_uses > allowed THEN
        RAISE EXCEPTION 'Download quota of the copy exceeded' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER download_link_check BEFORE INSERT ON tt.download_link
    FOR EACH ROW EXECUTE FUNCTION tt.check_download_link();

-- Consomme un usage, dans la transaction appelante, et journalise le téléchargement. Renvoie l'identifiant
-- du téléchargement, ou NULL pour tout refus (le service répond alors 404, sans dire pourquoi). Un refus ne
-- consomme rien : le compte, le destinataire et l'état sont vérifiés avant de verrouiller le lien, et une
-- tentative d'un autre compte ne peut pas épuiser le lien du destinataire.
CREATE FUNCTION tt.consume_download(org uuid, actor uuid, target_copy uuid, token bytea, correlation uuid)
RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    c tt.distribution_copy;
    d tt.distribution;
    r tt.recipient;
    l tt.download_link;
    allowed smallint;
    downloaded uuid;
BEGIN
    IF org IS NULL OR actor IS NULL OR target_copy IS NULL OR correlation IS NULL
       OR token IS NULL OR octet_length(token) <> 32 THEN
        RETURN NULL;
    END IF;
    SELECT * INTO c FROM tt.distribution_copy WHERE id = target_copy AND organization_id = org;
    IF NOT FOUND THEN
        RETURN NULL;
    END IF;
    SELECT * INTO r FROM tt.recipient WHERE id = c.recipient_id FOR SHARE;
    IF r.user_id <> actor OR r.status <> 'ACTIVE' OR r.valid_until <= statement_timestamp()
       OR NOT tt.distribution_actor_ok(org, actor, 'DESTINATAIRE') THEN
        RETURN NULL;
    END IF;
    SELECT * INTO d FROM tt.distribution WHERE id = c.distribution_id FOR SHARE;
    IF d.state <> 'VALIDATED' THEN
        RETURN NULL;
    END IF;
    SELECT quota INTO allowed FROM tt.distribution_recipient
     WHERE distribution_id = c.distribution_id AND recipient_id = c.recipient_id FOR UPDATE;
    SELECT * INTO l FROM tt.download_link
     WHERE token_sha256 = token AND copy_id = c.id AND organization_id = org FOR UPDATE;
    IF NOT FOUND OR l.expires_at <= statement_timestamp()
       OR (SELECT count(*) FROM tt.copy_download WHERE link_id = l.id) >= l.max_uses
       OR (SELECT count(*) FROM tt.copy_download WHERE copy_id = c.id) >= allowed THEN
        RETURN NULL;
    END IF;
    INSERT INTO tt.copy_download (organization_id, copy_id, link_id, user_id, correlation_id)
        VALUES (org, c.id, l.id, actor, correlation) RETURNING id INTO downloaded;
    RETURN downloaded;
END;
$$;

-- ----------------------------------------------------------------------------------------------- droits

REVOKE ALL ON FUNCTION tt.registry_entry_payload(tt.registry_entry), tt.registry_copy_matches(tt.registry_entry),
    tt.registry_append(tt.registry_entry), tt.append_registry_copy(uuid, uuid, uuid),
    tt.append_registry_revocation(uuid, uuid, uuid), tt.append_registry_correction(uuid, bigint, uuid, text),
    tt.registry_verify(uuid), tt.check_registry_signature(), tt.registry_entry_signed(uuid, bigint),
    tt.check_distribution_revocable(uuid), tt.download_reserved_uses(uuid), tt.check_download_link(),
    tt.consume_download(uuid, uuid, uuid, bytea, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tt.append_registry_copy(uuid, uuid, uuid), tt.append_registry_revocation(uuid, uuid, uuid),
    tt.append_registry_correction(uuid, bigint, uuid, text), tt.registry_verify(uuid),
    tt.consume_download(uuid, uuid, uuid, bytea, uuid) TO tt_app;
GRANT EXECUTE ON FUNCTION tt.registry_verify(uuid) TO tt_audit_reader;

-- Registre et journal : lecture ; écriture seulement par les fonctions ci-dessus. Signatures et liens :
-- lecture et ajout, contrôlés par déclencheur. Aucune modification ni suppression.
GRANT SELECT ON tt.registry_entry, tt.copy_download TO tt_app;
GRANT SELECT, INSERT ON tt.registry_signature, tt.download_link TO tt_app;
GRANT SELECT ON tt.registry_entry, tt.registry_signature TO tt_audit_reader;
