-- V10 : jeux de données importés (lot feat/business-import-api, Yosr Omrane).
-- PostgreSQL ne contient que des métadonnées : ni tuple, ni clé de chiffrement (cahier conceptuel §2.5).
-- Chaque table porte organization_id ; les clés étrangères composites empêchent un schéma ou une
-- version de pointer vers le jeu d'une autre organisation.

-- Un jeu de données et son statut. Seul le statut évolue, et seulement IMPORTED -> PROTECTED | FAILED.
CREATE TABLE tt.dataset (
    id uuid PRIMARY KEY,
    organization_id uuid NOT NULL REFERENCES tt.organization,
    name text NOT NULL CHECK (length(btrim(name)) BETWEEN 1 AND 200 AND name !~ '[[:cntrl:]]'),
    status text NOT NULL DEFAULT 'IMPORTED' CHECK (status IN ('IMPORTED', 'PROTECTED', 'FAILED')),
    created_by uuid NOT NULL REFERENCES tt.app_user (id),
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    UNIQUE (organization_id, id)
);
CREATE INDEX dataset_by_organization ON tt.dataset (organization_id, created_at DESC, id);

-- Schéma versionné d'un jeu : l'identité d'une cellule contient la version du schéma.
CREATE TABLE tt.dataset_schema (
    organization_id uuid NOT NULL,
    dataset_id uuid NOT NULL,
    schema_version integer NOT NULL CHECK (schema_version >= 1),
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (dataset_id, schema_version),
    UNIQUE (organization_id, dataset_id, schema_version),
    FOREIGN KEY (organization_id, dataset_id) REFERENCES tt.dataset (organization_id, id)
);

-- Attributs d'un schéma. Mêmes règles que le moteur QIM (tupletrace-qim, Attribute) :
-- une colonne ELIGIBLE est numérique, avec 0 < step <= tolerance ; les autres ont tolerance = 0.
CREATE TABLE tt.dataset_attribute (
    organization_id uuid NOT NULL,
    dataset_id uuid NOT NULL,
    schema_version integer NOT NULL,
    attribute_id integer NOT NULL CHECK (attribute_id >= 1),
    name text NOT NULL CHECK (length(name) BETWEEN 1 AND 200 AND name = btrim(name) AND name !~ '[[:cntrl:]]'),
    data_type text NOT NULL CHECK (data_type IN ('INTEGER', 'DECIMAL', 'TEXT', 'DATE', 'CATEGORY')),
    decimal_precision smallint,
    decimal_scale smallint,
    role text NOT NULL CHECK (role IN ('CLE', 'INTERDIT', 'ELIGIBLE')),
    tolerance numeric NOT NULL DEFAULT 0 CHECK (tolerance >= 0),
    step numeric,
    PRIMARY KEY (dataset_id, schema_version, attribute_id),
    FOREIGN KEY (organization_id, dataset_id, schema_version)
        REFERENCES tt.dataset_schema (organization_id, dataset_id, schema_version),
    CHECK ((data_type = 'DECIMAL') = (decimal_precision IS NOT NULL AND decimal_scale IS NOT NULL)),
    CHECK (decimal_precision IS NULL OR (decimal_precision BETWEEN 1 AND 18 AND decimal_scale BETWEEN 0 AND decimal_precision)),
    CHECK ((role = 'ELIGIBLE') = (step IS NOT NULL)),
    CHECK (role = 'ELIGIBLE' OR tolerance = 0),
    CHECK (role <> 'ELIGIBLE' OR (data_type IN ('INTEGER', 'DECIMAL') AND tolerance > 0 AND step > 0 AND step <= tolerance))
);
CREATE UNIQUE INDEX dataset_attribute_name ON tt.dataset_attribute (dataset_id, schema_version, lower(name));

-- Une version du contenu. Le fichier chiffré vit hors base ; on ne garde que son nom (jamais un chemin),
-- l'empreinte SHA-256 du contenu canonique et les versions de clé et de format nécessaires pour le relire.
CREATE TABLE tt.dataset_version (
    id uuid PRIMARY KEY,
    organization_id uuid NOT NULL,
    dataset_id uuid NOT NULL,
    version_no integer NOT NULL CHECK (version_no >= 1),
    schema_version integer NOT NULL,
    kind text NOT NULL CHECK (kind IN ('ORIGINAL', 'PROTECTED')),
    parent_version_id uuid,
    row_count bigint NOT NULL CHECK (row_count BETWEEN 0 AND 1000000),
    content_sha256 bytea NOT NULL CHECK (octet_length(content_sha256) = 32),
    storage_ref text NOT NULL UNIQUE
        CHECK (storage_ref ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.ttseg$'),
    key_version integer NOT NULL CHECK (key_version >= 1),
    format_version smallint NOT NULL CHECK (format_version >= 1),
    created_by uuid NOT NULL REFERENCES tt.app_user (id),
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    UNIQUE (dataset_id, version_no),
    UNIQUE (organization_id, dataset_id, id),
    FOREIGN KEY (organization_id, dataset_id, schema_version)
        REFERENCES tt.dataset_schema (organization_id, dataset_id, schema_version),
    -- Une version protégée dérive d'une version du même jeu et de la même organisation.
    FOREIGN KEY (organization_id, dataset_id, parent_version_id)
        REFERENCES tt.dataset_version (organization_id, dataset_id, id),
    CHECK ((kind = 'ORIGINAL') = (parent_version_id IS NULL))
);

-- L'auteur doit appartenir à l'organisation au moment de l'écriture. Comme pour l'audit (V8), on ne
-- fige pas cette appartenance par une clé composite : un transfert ultérieur du compte reste possible.
-- SECURITY DEFINER : le verrou FOR SHARE exige un droit que tt_app n'a pas sur app_user.
CREATE FUNCTION tt.check_dataset_author() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    PERFORM 1 FROM tt.app_user WHERE id = NEW.created_by AND organization_id = NEW.organization_id FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Dataset author outside organization' USING ERRCODE = '23503';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER dataset_check_author BEFORE INSERT ON tt.dataset
    FOR EACH ROW EXECUTE FUNCTION tt.check_dataset_author();
CREATE TRIGGER dataset_version_check_author BEFORE INSERT ON tt.dataset_version
    FOR EACH ROW EXECUTE FUNCTION tt.check_dataset_author();

-- Seule transition permise : IMPORTED -> PROTECTED ou FAILED ; aucune autre colonne ne change.
CREATE FUNCTION tt.guard_dataset_update() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF (NEW.id, NEW.organization_id, NEW.name, NEW.created_by, NEW.created_at)
       IS DISTINCT FROM (OLD.id, OLD.organization_id, OLD.name, OLD.created_by, OLD.created_at) THEN
        RAISE EXCEPTION 'Only the dataset status can change' USING ERRCODE = '55000';
    END IF;
    IF NOT (OLD.status = 'IMPORTED' AND NEW.status IN ('PROTECTED', 'FAILED')) THEN
        RAISE EXCEPTION 'Dataset status transition refused' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER dataset_guard_update BEFORE UPDATE ON tt.dataset
    FOR EACH ROW EXECUTE FUNCTION tt.guard_dataset_update();

-- Schémas, attributs et versions sont en ajout seul, comme le journal d'audit.
CREATE FUNCTION tt.reject_dataset_rewrite() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    RAISE EXCEPTION '% is append-only', TG_TABLE_NAME USING ERRCODE = '55000';
END;
$$;

CREATE TRIGGER dataset_schema_append_only BEFORE UPDATE OR DELETE OR TRUNCATE ON tt.dataset_schema
    FOR EACH STATEMENT EXECUTE FUNCTION tt.reject_dataset_rewrite();
CREATE TRIGGER dataset_attribute_append_only BEFORE UPDATE OR DELETE OR TRUNCATE ON tt.dataset_attribute
    FOR EACH STATEMENT EXECUTE FUNCTION tt.reject_dataset_rewrite();
CREATE TRIGGER dataset_version_append_only BEFORE UPDATE OR DELETE OR TRUNCATE ON tt.dataset_version
    FOR EACH STATEMENT EXECUTE FUNCTION tt.reject_dataset_rewrite();

-- Le compte applicatif lit et ajoute ; il ne supprime rien et ne modifie que le statut.
GRANT SELECT, INSERT ON tt.dataset, tt.dataset_schema, tt.dataset_attribute, tt.dataset_version TO tt_app;
GRANT UPDATE (status) ON tt.dataset TO tt_app;
