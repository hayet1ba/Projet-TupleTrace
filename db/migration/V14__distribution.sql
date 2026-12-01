-- V14 : distribution de copies individualisées (Yosr Omrane). Cahier conceptuel §2.5 et §5.2 à 5.5,
-- CdC §6.7 ; SR-CON-02, SR-CON-05, SR-AUZ-02, SR-AUZ-03, SR-INT-06, SR-PRV-01.
--
-- Quatre tables, toutes rattachées à une organisation par des clés étrangères composites :
--   recipient               profil de destinataire : un compte DESTINATAIRE actif de l'organisation ;
--   distribution            demande de distribution d'une version PROTECTED, à quatre yeux ;
--   distribution_recipient  destinataires prévus et quota, fixés pendant la préparation ;
--   distribution_copy       copie individualisée, une par destinataire prévu, en ajout seul.
-- L'original (version ORIGINAL) ne peut jamais être distribué (SR-CON-02).
--
-- États (CdC §6.7) : PENDING -> VALIDATED, PENDING -> FAILED, VALIDATED -> REVOKED ; FAILED et
-- REVOKED sont finaux. Une annulation est PENDING -> FAILED avec failure_code = 'CANCELLED'.
--
-- LACUNE TEMPORAIRE : le CdC exige qu'une distribution ne passe à VALIDATED qu'après signature du
-- registre de distribution (SR-INT-05, SR-NRP-04). Ce registre viendra dans une migration ultérieure
-- (V16 ou plus ; V15 est réservée au vocabulaire d'audit). Jusque-là, VALIDATED exige seulement une
-- copie par destinataire prévu. Cette migration ultérieure remplacera
-- tt.check_distribution_publishable(uuid) par CREATE OR REPLACE pour exiger aussi l'entrée de registre.
--
-- Limite connue : les destinataires sont des comptes de l'organisation propriétaire ; les partenaires
-- d'une autre organisation inscrite sont hors périmètre.
--
-- Aucune sous-clé n'est stockée (SR-CON-05) : une copie garde de quoi la redériver (organisation, jeu,
-- version source, identifiant de copie, destinataire, marking_key_version, scheme_version).
-- Aucune contrainte d'audit n'est modifiée (vocabulaire : Chaima, V15).

-- Constante unique : au plus 30 destinataires distincts par jeu (CdC, objectif OM-2 : « ≤ 30
-- destinataires par jeu »), comptés sur les distributions non FAILED du jeu.
CREATE FUNCTION tt.distribution_max_recipients_per_dataset() RETURNS integer
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog, pg_temp AS $$ SELECT 30 $$;

-- Vrai si le compte est ACTIVE, membre de l'organisation et titulaire du rôle ; verrouille le compte
-- et l'attribution jusqu'au commit (une révocation concurrente attend). Appelée par les déclencheurs
-- SECURITY DEFINER ci-dessous : tt_app n'a pas le droit de verrouiller ces tables.
CREATE FUNCTION tt.distribution_actor_ok(org uuid, actor uuid, required_role text) RETURNS boolean
LANGUAGE sql SET search_path = pg_catalog, pg_temp AS $$
    SELECT EXISTS (SELECT FROM tt.app_user a
                   JOIN tt.role_assignment r ON r.user_id = a.id AND r.organization_id = a.organization_id
                   WHERE a.id = actor AND a.organization_id = org AND a.status = 'ACTIVE'
                     AND r.role_name = required_role
                   FOR SHARE OF a, r)
$$;

-- ------------------------------------------------------------------------------------------ recipient

CREATE TABLE tt.recipient (
    id uuid PRIMARY KEY,
    organization_id uuid NOT NULL,
    user_id uuid NOT NULL,
    purpose text NOT NULL CHECK (length(btrim(purpose)) BETWEEN 1 AND 500 AND purpose !~ '[[:cntrl:]]'),
    valid_until timestamptz NOT NULL,
    status text NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'REVOKED')),
    created_by uuid NOT NULL REFERENCES tt.app_user (id),
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    UNIQUE (organization_id, id),
    -- Le compte destinataire appartient forcément à la même organisation.
    FOREIGN KEY (organization_id, user_id) REFERENCES tt.app_user (organization_id, id),
    CHECK (valid_until > created_at)
);
-- Un seul profil ACTIVE par compte ; un compte révoqué peut recevoir un nouveau profil.
CREATE UNIQUE INDEX recipient_one_active_profile ON tt.recipient (organization_id, user_id) WHERE status = 'ACTIVE';
CREATE INDEX recipient_by_organization ON tt.recipient (organization_id, created_at DESC, id);

CREATE FUNCTION tt.check_recipient_insert() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF NEW.status <> 'ACTIVE' THEN
        RAISE EXCEPTION 'A recipient profile starts ACTIVE' USING ERRCODE = '23514';
    END IF;
    NEW.created_at := statement_timestamp();
    IF NEW.valid_until <= NEW.created_at THEN
        RAISE EXCEPTION 'Recipient validity already over' USING ERRCODE = '23514';
    END IF;
    IF NOT tt.distribution_actor_ok(NEW.organization_id, NEW.user_id, 'DESTINATAIRE') THEN
        RAISE EXCEPTION 'Recipient account must be active with role DESTINATAIRE' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END;
$$;

-- Seuls le statut (ACTIVE -> REVOKED, définitif) et la validité (jamais prolongée) changent.
CREATE FUNCTION tt.guard_recipient_update() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF (NEW.id, NEW.organization_id, NEW.user_id, NEW.purpose, NEW.created_by, NEW.created_at)
       IS DISTINCT FROM (OLD.id, OLD.organization_id, OLD.user_id, OLD.purpose, OLD.created_by, OLD.created_at) THEN
        RAISE EXCEPTION 'Only the status and validity of a recipient can change' USING ERRCODE = '55000';
    END IF;
    IF OLD.status = 'REVOKED' THEN
        RAISE EXCEPTION 'A revoked recipient is final' USING ERRCODE = '23514';
    END IF;
    IF NEW.valid_until > OLD.valid_until THEN
        RAISE EXCEPTION 'Recipient validity can only be shortened' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER recipient_check_insert BEFORE INSERT ON tt.recipient
    FOR EACH ROW EXECUTE FUNCTION tt.check_recipient_insert();
CREATE TRIGGER recipient_check_author BEFORE INSERT ON tt.recipient
    FOR EACH ROW EXECUTE FUNCTION tt.check_dataset_author();
CREATE TRIGGER recipient_guard_update BEFORE UPDATE ON tt.recipient
    FOR EACH ROW EXECUTE FUNCTION tt.guard_recipient_update();
CREATE TRIGGER recipient_no_delete BEFORE DELETE OR TRUNCATE ON tt.recipient
    FOR EACH STATEMENT EXECUTE FUNCTION tt.reject_dataset_rewrite();

-- --------------------------------------------------------------------------------------- distribution

CREATE TABLE tt.distribution (
    id uuid PRIMARY KEY,
    organization_id uuid NOT NULL,
    dataset_id uuid NOT NULL,
    -- La version distribuée : toujours une version PROTECTED (déclencheur), jamais l'original.
    version_id uuid NOT NULL,
    state text NOT NULL DEFAULT 'PENDING' CHECK (state IN ('PENDING', 'VALIDATED', 'FAILED', 'REVOKED')),
    prepared_by uuid NOT NULL REFERENCES tt.app_user (id),
    prepared_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    validated_by uuid REFERENCES tt.app_user (id),
    validated_at timestamptz,
    -- Fin : annulation ou échec (FAILED), ou révocation (REVOKED). ended_by est vide pour un échec système.
    ended_by uuid REFERENCES tt.app_user (id),
    ended_at timestamptz,
    failure_code text CHECK (failure_code IN
        ('CANCELLED', 'GENERATION_FAILED', 'TOLERANCE_EXCEEDED', 'AUTHORIZATION_REVOKED', 'TIMEOUT')),
    UNIQUE (organization_id, id),
    FOREIGN KEY (organization_id, dataset_id) REFERENCES tt.dataset (organization_id, id),
    FOREIGN KEY (organization_id, dataset_id, version_id)
        REFERENCES tt.dataset_version (organization_id, dataset_id, id),
    -- Quatre yeux (SR-AUZ-03) : le validateur n'est jamais le préparateur.
    CHECK (validated_by IS NULL OR validated_by <> prepared_by),
    CHECK ((validated_by IS NULL) = (validated_at IS NULL)),
    CHECK ((validated_by IS NOT NULL) = (state IN ('VALIDATED', 'REVOKED'))),
    CHECK ((ended_at IS NOT NULL) = (state IN ('FAILED', 'REVOKED'))),
    CHECK (ended_by IS NULL OR ended_at IS NOT NULL),
    CHECK (state <> 'REVOKED' OR ended_by IS NOT NULL),
    CHECK ((failure_code IS NOT NULL) = (state = 'FAILED')),
    CHECK (failure_code IS DISTINCT FROM 'CANCELLED' OR ended_by IS NOT NULL)
);
CREATE INDEX distribution_by_dataset ON tt.distribution (organization_id, dataset_id, prepared_at DESC, id);

CREATE FUNCTION tt.check_distribution_insert() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    version_kind text;
BEGIN
    IF NEW.state <> 'PENDING' OR NEW.validated_by IS NOT NULL OR NEW.validated_at IS NOT NULL
       OR NEW.ended_by IS NOT NULL OR NEW.ended_at IS NOT NULL OR NEW.failure_code IS NOT NULL THEN
        RAISE EXCEPTION 'A distribution starts PENDING' USING ERRCODE = '23514';
    END IF;
    SELECT kind INTO version_kind FROM tt.dataset_version
     WHERE id = NEW.version_id AND organization_id = NEW.organization_id AND dataset_id = NEW.dataset_id;
    IF version_kind IS NULL THEN
        RAISE EXCEPTION 'Distribution version outside dataset' USING ERRCODE = '23503';
    END IF;
    IF version_kind <> 'PROTECTED' THEN
        RAISE EXCEPTION 'Only a PROTECTED version can be distributed' USING ERRCODE = '23514';
    END IF;
    IF NOT tt.distribution_actor_ok(NEW.organization_id, NEW.prepared_by, 'GESTIONNAIRE') THEN
        RAISE EXCEPTION 'The preparer must be an active GESTIONNAIRE' USING ERRCODE = '42501';
    END IF;
    NEW.prepared_at := statement_timestamp();
    RETURN NEW;
END;
$$;

-- Conditions pour publier (PENDING -> VALIDATED). Remplacée par CREATE OR REPLACE dans la migration
-- du registre signé (V16 ou plus), qui y ajoutera : « une entrée de registre signée existe ».
CREATE FUNCTION tt.check_distribution_publishable(target_distribution uuid) RETURNS void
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
END;
$$;

-- Seules trois transitions sont permises ; les horodatages sont posés par la base.
CREATE FUNCTION tt.guard_distribution_update() RETURNS trigger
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
        NEW.ended_at := statement_timestamp();
    ELSE
        RAISE EXCEPTION 'Distribution state transition refused' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER distribution_check_insert BEFORE INSERT ON tt.distribution
    FOR EACH ROW EXECUTE FUNCTION tt.check_distribution_insert();
CREATE TRIGGER distribution_guard_update BEFORE UPDATE ON tt.distribution
    FOR EACH ROW EXECUTE FUNCTION tt.guard_distribution_update();
CREATE TRIGGER distribution_no_delete BEFORE DELETE OR TRUNCATE ON tt.distribution
    FOR EACH STATEMENT EXECUTE FUNCTION tt.reject_dataset_rewrite();

-- ----------------------------------------------------------------------------- distribution_recipient

CREATE TABLE tt.distribution_recipient (
    organization_id uuid NOT NULL,
    distribution_id uuid NOT NULL,
    recipient_id uuid NOT NULL,
    -- Téléchargements permis pour cette copie (le CdC ne fixe pas de valeur : 1 à 10).
    quota smallint NOT NULL CHECK (quota BETWEEN 1 AND 10),
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (distribution_id, recipient_id),
    UNIQUE (organization_id, distribution_id, recipient_id),
    FOREIGN KEY (organization_id, distribution_id) REFERENCES tt.distribution (organization_id, id),
    FOREIGN KEY (organization_id, recipient_id) REFERENCES tt.recipient (organization_id, id)
);
CREATE INDEX distribution_recipient_by_recipient ON tt.distribution_recipient (organization_id, recipient_id);

CREATE FUNCTION tt.check_distribution_recipient() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    dist tt.distribution;
    rec tt.recipient;
    others integer;
BEGIN
    -- Verrou partagé : une validation ou une annulation concurrente attend la fin de cet ajout.
    SELECT * INTO dist FROM tt.distribution
     WHERE id = NEW.distribution_id AND organization_id = NEW.organization_id FOR SHARE;
    SELECT * INTO rec FROM tt.recipient
     WHERE id = NEW.recipient_id AND organization_id = NEW.organization_id FOR SHARE;
    IF dist.id IS NULL OR rec.id IS NULL THEN
        RAISE EXCEPTION 'Distribution or recipient outside organization' USING ERRCODE = '23503';
    END IF;
    IF dist.state <> 'PENDING' THEN
        RAISE EXCEPTION 'Recipients are fixed once the distribution leaves PENDING' USING ERRCODE = '23514';
    END IF;
    IF rec.status <> 'ACTIVE' OR rec.valid_until <= statement_timestamp() THEN
        RAISE EXCEPTION 'Recipient revoked or expired' USING ERRCODE = '23514';
    END IF;
    IF NOT tt.distribution_actor_ok(NEW.organization_id, rec.user_id, 'DESTINATAIRE') THEN
        RAISE EXCEPTION 'Recipient account must be active with role DESTINATAIRE' USING ERRCODE = '42501';
    END IF;
    -- Limite par jeu : le verrou sur le jeu sérialise deux préparations concurrentes du même jeu.
    PERFORM 1 FROM tt.dataset WHERE id = dist.dataset_id FOR NO KEY UPDATE;
    SELECT count(DISTINCT r.user_id) INTO others
      FROM tt.distribution_recipient p
      JOIN tt.distribution d ON d.id = p.distribution_id
      JOIN tt.recipient r ON r.id = p.recipient_id
     WHERE d.dataset_id = dist.dataset_id AND d.state <> 'FAILED' AND r.user_id <> rec.user_id;
    IF others + 1 > tt.distribution_max_recipients_per_dataset() THEN
        RAISE EXCEPTION 'Too many recipients for this dataset' USING ERRCODE = '23514';
    END IF;
    NEW.created_at := statement_timestamp();
    RETURN NEW;
END;
$$;

CREATE TRIGGER distribution_recipient_check BEFORE INSERT ON tt.distribution_recipient
    FOR EACH ROW EXECUTE FUNCTION tt.check_distribution_recipient();
CREATE TRIGGER distribution_recipient_append_only BEFORE UPDATE OR DELETE OR TRUNCATE ON tt.distribution_recipient
    FOR EACH STATEMENT EXECUTE FUNCTION tt.reject_dataset_rewrite();

-- ---------------------------------------------------------------------------------- distribution_copy

-- Copie individualisée. Source : la version PROTECTED de sa distribution (dataset_id, source_version_id,
-- vérifiés par déclencheur). Sous-clé jamais stockée : elle se redérive de organization_id, dataset_id,
-- source_version_id, id (copie), recipient_id, marking_key_version et scheme_version (SR-CON-05).
CREATE TABLE tt.distribution_copy (
    id uuid PRIMARY KEY,
    organization_id uuid NOT NULL,
    distribution_id uuid NOT NULL,
    recipient_id uuid NOT NULL,
    dataset_id uuid NOT NULL,
    source_version_id uuid NOT NULL,
    row_count bigint NOT NULL CHECK (row_count BETWEEN 0 AND 1000000),
    -- SHA-256 des octets effectivement conservés (SR-INT-04).
    content_sha256 bytea NOT NULL CHECK (octet_length(content_sha256) = 32),
    -- Un nom de fichier, jamais un chemin.
    storage_ref text NOT NULL UNIQUE
        CHECK (storage_ref ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.ttseg$'),
    key_version integer NOT NULL CHECK (key_version >= 1),
    format_version smallint NOT NULL CHECK (format_version >= 1),
    scheme_version smallint NOT NULL CHECK (scheme_version >= 1),
    marking_key_version integer NOT NULL CHECK (marking_key_version >= 1),
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    -- Une copie par destinataire et par distribution ; jamais pour un destinataire non prévu.
    UNIQUE (distribution_id, recipient_id),
    FOREIGN KEY (organization_id, distribution_id, recipient_id)
        REFERENCES tt.distribution_recipient (organization_id, distribution_id, recipient_id),
    FOREIGN KEY (organization_id, dataset_id, source_version_id)
        REFERENCES tt.dataset_version (organization_id, dataset_id, id)
);
CREATE INDEX distribution_copy_by_recipient ON tt.distribution_copy (organization_id, recipient_id);

CREATE FUNCTION tt.check_distribution_copy() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    dist tt.distribution;
    rec tt.recipient;
BEGIN
    SELECT * INTO dist FROM tt.distribution
     WHERE id = NEW.distribution_id AND organization_id = NEW.organization_id FOR SHARE;
    SELECT * INTO rec FROM tt.recipient
     WHERE id = NEW.recipient_id AND organization_id = NEW.organization_id FOR SHARE;
    IF dist.id IS NULL OR rec.id IS NULL THEN
        RAISE EXCEPTION 'Distribution or recipient outside organization' USING ERRCODE = '23503';
    END IF;
    IF dist.state <> 'PENDING' THEN
        RAISE EXCEPTION 'Copies are written only while the distribution is PENDING' USING ERRCODE = '23514';
    END IF;
    IF (NEW.dataset_id, NEW.source_version_id) IS DISTINCT FROM (dist.dataset_id, dist.version_id) THEN
        RAISE EXCEPTION 'A copy derives from the protected version of its distribution' USING ERRCODE = '23514';
    END IF;
    -- Autorisation réévaluée au moment de produire la copie (SR-AUZ-04).
    IF rec.status <> 'ACTIVE' OR rec.valid_until <= statement_timestamp() THEN
        RAISE EXCEPTION 'Recipient revoked or expired' USING ERRCODE = '23514';
    END IF;
    IF NOT tt.distribution_actor_ok(NEW.organization_id, rec.user_id, 'DESTINATAIRE') THEN
        RAISE EXCEPTION 'Recipient account must be active with role DESTINATAIRE' USING ERRCODE = '42501';
    END IF;
    NEW.created_at := statement_timestamp();
    RETURN NEW;
END;
$$;

CREATE TRIGGER distribution_copy_check BEFORE INSERT ON tt.distribution_copy
    FOR EACH ROW EXECUTE FUNCTION tt.check_distribution_copy();
-- L'association copie–destinataire ne change jamais (CA-17).
CREATE TRIGGER distribution_copy_append_only BEFORE UPDATE OR DELETE OR TRUNCATE ON tt.distribution_copy
    FOR EACH STATEMENT EXECUTE FUNCTION tt.reject_dataset_rewrite();

-- ----------------------------------------------------------------------------------------------- droits

REVOKE ALL ON FUNCTION tt.distribution_actor_ok(uuid, uuid, text), tt.check_distribution_publishable(uuid),
    tt.check_recipient_insert(), tt.guard_recipient_update(), tt.check_distribution_insert(),
    tt.guard_distribution_update(), tt.check_distribution_recipient(), tt.check_distribution_copy() FROM PUBLIC;
REVOKE ALL ON FUNCTION tt.distribution_max_recipients_per_dataset() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tt.distribution_max_recipients_per_dataset() TO tt_app;

-- Le compte applicatif lit et ajoute ; il ne supprime rien. Il ne modifie que le statut et la validité
-- d'un destinataire, et l'état d'une distribution (les horodatages sont posés par les déclencheurs).
GRANT SELECT, INSERT ON tt.recipient, tt.distribution, tt.distribution_recipient, tt.distribution_copy TO tt_app;
GRANT UPDATE (status, valid_until) ON tt.recipient TO tt_app;
GRANT UPDATE (state, validated_by, ended_by, failure_code) ON tt.distribution TO tt_app;
