-- V12 : protection d'un jeu de données (Yosr Omrane). La V13 (Chaima) exige que cette migration existe.
-- Une ligne = un acte de protection : une version ORIGINAL marquée par le moteur QIM, qui produit une
-- version PROTECTED (tt.dataset_version, V10). Le fichier protégé est celui de la version protégée
-- (storage_ref, V10) : cette table ne contient aucun nom de fichier, ni aucune clé.
-- Hors périmètre : distribution et copies individualisées (V14 ou plus), vocabulaire d'audit (V13).

CREATE TABLE tt.dataset_protection (
    id uuid PRIMARY KEY,
    organization_id uuid NOT NULL,
    dataset_id uuid NOT NULL,
    source_version_id uuid NOT NULL,
    -- Une version protégée a une seule origine. Le nombre de protections d'une même source est
    -- contrôlé par le service, pas par la base.
    protected_version_id uuid NOT NULL UNIQUE,
    -- Version de l'algorithme de marquage (1 = QIM actuel de tupletrace-qim), pour la détection future.
    scheme_version smallint NOT NULL CHECK (scheme_version >= 1),
    -- Numéro de la clé de marquage dans son keystore ; jamais la clé. Distinct de
    -- dataset_version.key_version, qui désigne la clé AES de stockage.
    marking_key_version integer NOT NULL CHECK (marking_key_version >= 1),
    -- Mêmes bornes que MarkingParameters (MIN_GAMMA, MAX_GAMMA).
    gamma smallint NOT NULL CHECK (gamma BETWEEN 2 AND 20),
    -- SHA-256 des octets lus par le moteur ; égal au content_sha256 de la source (trigger ci-dessous).
    source_sha256 bytea NOT NULL CHECK (octet_length(source_sha256) = 32),
    -- Rapport de qualité (BF-WM-02) : comptes de cellules marquées et modifiées, écarts maximal et
    -- moyen, moyenne et variance avant et après, par colonne. Les extrêmes (minBefore, maxBefore,
    -- minAfter, maxAfter) du QualityReport sont volontairement exclus : ce sont de vraies valeurs de
    -- tuples, qui seraient en clair ici alors que le contenu est chiffré sur disque.
    quality_report jsonb NOT NULL CHECK (
        jsonb_typeof(quality_report) = 'object'
        AND octet_length(quality_report::text) <= 65536
        AND NOT quality_report @? 'lax $.**.minBefore'
        AND NOT quality_report @? 'lax $.**.maxBefore'
        AND NOT quality_report @? 'lax $.**.minAfter'
        AND NOT quality_report @? 'lax $.**.maxAfter'),
    created_by uuid NOT NULL REFERENCES tt.app_user (id),
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    -- Clés composites : la source et la version protégée appartiennent au même jeu et à la même organisation.
    FOREIGN KEY (organization_id, dataset_id) REFERENCES tt.dataset (organization_id, id),
    FOREIGN KEY (organization_id, dataset_id, source_version_id)
        REFERENCES tt.dataset_version (organization_id, dataset_id, id),
    FOREIGN KEY (organization_id, dataset_id, protected_version_id)
        REFERENCES tt.dataset_version (organization_id, dataset_id, id),
    CHECK (source_version_id <> protected_version_id)
);
CREATE INDEX dataset_protection_by_dataset ON tt.dataset_protection (organization_id, dataset_id, created_at DESC, id);

-- Ce qu'une clé étrangère ne peut pas vérifier : la source est ORIGINAL, la version protégée en dérive
-- directement, avec le même schéma et le même nombre de lignes (le marquage modifie des cellules,
-- jamais des lignes), et le moteur a lu exactement le contenu enregistré pour la source.
-- Les versions sont en ajout seul (V10) : aucun verrou nécessaire ; tt_app a déjà SELECT sur dataset_version.
CREATE FUNCTION tt.check_dataset_protection() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    src tt.dataset_version;
    prot tt.dataset_version;
BEGIN
    SELECT * INTO src FROM tt.dataset_version
     WHERE id = NEW.source_version_id AND organization_id = NEW.organization_id AND dataset_id = NEW.dataset_id;
    SELECT * INTO prot FROM tt.dataset_version
     WHERE id = NEW.protected_version_id AND organization_id = NEW.organization_id AND dataset_id = NEW.dataset_id;
    IF src.id IS NULL OR prot.id IS NULL THEN
        RAISE EXCEPTION 'Protection versions outside dataset' USING ERRCODE = '23503';
    END IF;
    IF src.kind <> 'ORIGINAL' OR prot.kind <> 'PROTECTED'
       OR prot.parent_version_id IS DISTINCT FROM src.id
       OR prot.schema_version <> src.schema_version
       OR prot.row_count <> src.row_count THEN
        RAISE EXCEPTION 'Protection does not match its versions' USING ERRCODE = '23514';
    END IF;
    IF NEW.source_sha256 IS DISTINCT FROM src.content_sha256 THEN
        RAISE EXCEPTION 'Protection source digest mismatch' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER dataset_protection_check BEFORE INSERT ON tt.dataset_protection
    FOR EACH ROW EXECUTE FUNCTION tt.check_dataset_protection();
-- L'auteur appartient à l'organisation (fonction de V10, générique sur created_by / organization_id).
CREATE TRIGGER dataset_protection_check_author BEFORE INSERT ON tt.dataset_protection
    FOR EACH ROW EXECUTE FUNCTION tt.check_dataset_author();
-- Historique en ajout seul, même pour le propriétaire du schéma (fonction de V10).
CREATE TRIGGER dataset_protection_append_only BEFORE UPDATE OR DELETE OR TRUNCATE ON tt.dataset_protection
    FOR EACH STATEMENT EXECUTE FUNCTION tt.reject_dataset_rewrite();

-- Le compte applicatif lit et ajoute, rien d'autre.
GRANT SELECT, INSERT ON tt.dataset_protection TO tt_app;
