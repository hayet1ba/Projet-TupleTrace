-- Policy is platform-wide; membership and every decision remain organisation-bound.
CREATE TABLE tt.rbac_role (name text PRIMARY KEY CHECK (name ~ '^[A-Z][A-Z_]{0,62}$'));
CREATE TABLE tt.rbac_permission (name text PRIMARY KEY CHECK (name ~ '^[a-z]+:[a-z]+$'));
CREATE TABLE tt.rbac_role_permission (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    role_name text NOT NULL REFERENCES tt.rbac_role,
    permission text NOT NULL REFERENCES tt.rbac_permission,
    enabled boolean NOT NULL,
    change_correlation uuid CHECK (change_correlation IS NULL), -- transient trigger input
    UNIQUE(role_name, permission)
);
INSERT INTO tt.rbac_role VALUES ('PROPRIETAIRE'),('GESTIONNAIRE'),('DESTINATAIRE'),
    ('ENQUETEUR'),('ADMINISTRATEUR'),('AUDITEUR');
ALTER TABLE tt.role_assignment ADD FOREIGN KEY(role_name) REFERENCES tt.rbac_role(name);
INSERT INTO tt.rbac_permission VALUES ('datasets:read'),('datasets:import'),('datasets:protect'),
    ('recipients:manage'),('distributions:prepare'),('distributions:validate'),('copies:download'),
    ('audit:read'),('iam:admin'),('private:read'),('organizations:read');
INSERT INTO tt.rbac_role_permission(role_name, permission, enabled)
SELECT r.name,p.name,(r.name,p.name) IN (
    ('PROPRIETAIRE','datasets:read'),('PROPRIETAIRE','datasets:import'),('PROPRIETAIRE','datasets:protect'),
    ('PROPRIETAIRE','distributions:validate'),('GESTIONNAIRE','recipients:manage'),
    ('GESTIONNAIRE','distributions:prepare'),('DESTINATAIRE','copies:download'),
    ('AUDITEUR','audit:read'),('AUDITEUR','private:read'),('AUDITEUR','organizations:read'),
    ('ADMINISTRATEUR','iam:admin'))
FROM tt.rbac_role r CROSS JOIN tt.rbac_permission p;

-- Every request reads the current committed policy.
CREATE FUNCTION tt.rbac_permissions(subject uuid, org uuid) RETURNS SETOF text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    SELECT rp.permission FROM tt.app_user u JOIN tt.organization o ON o.id=u.organization_id
    JOIN tt.role_assignment r ON (r.user_id,r.organization_id)=(u.id,o.id)
    JOIN tt.rbac_role_permission rp ON rp.role_name=r.role_name
    WHERE u.id=subject AND o.id=org AND u.status='ACTIVE' AND o.status='ACTIVE' AND rp.enabled
    GROUP BY rp.permission
$$;
-- Critical decisions lock only the matching grant until the transaction completes.
CREATE FUNCTION tt.rbac_allowed(subject uuid, org uuid, capability text) RETURNS boolean
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    SELECT EXISTS (SELECT FROM tt.app_user u JOIN tt.organization o ON o.id=u.organization_id
       JOIN tt.role_assignment r ON (r.user_id,r.organization_id)=(u.id,o.id)
       JOIN tt.rbac_role_permission rp ON rp.role_name=r.role_name
       WHERE u.id=subject AND o.id=org AND u.status='ACTIVE' AND o.status='ACTIVE'
         AND rp.permission=capability AND rp.enabled ORDER BY rp.id FOR SHARE OF rp,r,u,o)
$$;
REVOKE ALL ON FUNCTION tt.rbac_allowed(uuid,uuid,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tt.rbac_allowed(uuid,uuid,text) TO tt_app;
-- Bindings have permanent audit target IDs. Even a direct UPDATE by a maintenance
-- operator must take the same audit path. The owner remains trusted for DDL.
CREATE FUNCTION tt.rbac_audit_change() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF TG_OP <> 'UPDATE' THEN RAISE EXCEPTION 'Policy binding is permanent'; END IF;
    IF (OLD.id,OLD.role_name,OLD.permission) IS DISTINCT FROM (NEW.id,NEW.role_name,NEW.permission)
        THEN RAISE EXCEPTION 'Policy binding is immutable'; END IF;
    IF NEW.enabled IS DISTINCT FROM OLD.enabled THEN
        PERFORM tt.append_audit_event(NULL,NULL,CASE WHEN NEW.enabled THEN 'RBAC_PERMISSION_GRANTED'
            ELSE 'RBAC_PERMISSION_REVOKED' END,coalesce(NEW.change_correlation,gen_random_uuid()),NEW.id);
    END IF;
    NEW.change_correlation := NULL;
    RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION tt.rbac_audit_change() FROM PUBLIC;
CREATE TRIGGER rbac_audit_change BEFORE INSERT OR UPDATE OR DELETE ON tt.rbac_role_permission
    FOR EACH ROW EXECUTE FUNCTION tt.rbac_audit_change();
CREATE TRIGGER rbac_no_truncate BEFORE TRUNCATE ON tt.rbac_role_permission
    FOR EACH STATEMENT EXECUTE FUNCTION tt.rbac_audit_change();

-- The trusted PostgreSQL policy operator supplies a change correlation. No application grant.
CREATE FUNCTION tt.rbac_set_permission(role_value text, permission_value text, enable boolean, correlation uuid)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF enable IS NULL OR correlation IS NULL THEN RAISE EXCEPTION 'Invalid policy change'; END IF;
    UPDATE tt.rbac_role_permission SET enabled=enable,change_correlation=correlation
        WHERE role_name=role_value AND permission=permission_value;
    IF NOT FOUND THEN RAISE EXCEPTION 'Unknown policy binding'; END IF;
END $$;
REVOKE ALL ON tt.rbac_role,tt.rbac_permission,tt.rbac_role_permission FROM PUBLIC,tt_app;
REVOKE ALL ON FUNCTION tt.rbac_permissions(uuid,uuid),tt.rbac_set_permission(text,text,boolean,uuid)
    FROM PUBLIC,tt_app;
GRANT EXECUTE ON FUNCTION tt.rbac_permissions(uuid,uuid) TO tt_app;

ALTER FUNCTION tt.iam_admin(uuid,uuid,uuid,timestamptz,text,uuid,text,text,bytea,uuid)
    RENAME TO iam_admin_authorized;
REVOKE ALL ON FUNCTION tt.iam_admin_authorized(uuid,uuid,uuid,timestamptz,text,uuid,text,text,bytea,uuid)
    FROM tt_app,PUBLIC;
CREATE FUNCTION tt.iam_admin(actor uuid,o uuid,f uuid,t timestamptz,action text,target uuid,mail text,
    role_value text,d bytea,c uuid) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF NOT tt.rbac_allowed(actor,o,'iam:admin') THEN RETURN false; END IF;
    RETURN tt.iam_admin_authorized(actor,o,f,t,action,target,mail,role_value,d,c);
END $$;
REVOKE ALL ON FUNCTION tt.iam_admin(uuid,uuid,uuid,timestamptz,text,uuid,text,text,bytea,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tt.iam_admin(uuid,uuid,uuid,timestamptz,text,uuid,text,text,bytea,uuid) TO tt_app;

-- append_audit_event is callable by tt_app for ordinary events. Reserve the two
-- policy markers to database logins authorized to administer policy.
CREATE FUNCTION tt.rbac_guard_audit_marker() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF NOT has_function_privilege(session_user,'tt.rbac_set_permission(text,text,boolean,uuid)','EXECUTE')
        THEN RAISE EXCEPTION 'Policy audit marker denied' USING ERRCODE='42501'; END IF;
    RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION tt.rbac_guard_audit_marker() FROM PUBLIC;
CREATE TRIGGER rbac_guard_audit_marker BEFORE INSERT ON tt.audit_event
    FOR EACH ROW WHEN (NEW.event_type IN ('RBAC_PERMISSION_GRANTED','RBAC_PERMISSION_REVOKED'))
    EXECUTE FUNCTION tt.rbac_guard_audit_marker();

CREATE OR REPLACE FUNCTION tt.audit_page(u uuid, org uuid, cursor_no bigint, page_size integer)
RETURNS SETOF tt.audit_event LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT e.* FROM tt.audit_event e WHERE e.organization_id=org AND e.sequence_no>cursor_no
 AND page_size BETWEEN 1 AND 100 AND cursor_no>=0 AND EXISTS
 (SELECT FROM tt.rbac_permissions(u,org) AS p WHERE p='audit:read')
 ORDER BY e.sequence_no LIMIT greatest(0,least(page_size,100))
$$;

-- V14/V16 still verify statutory roles, ownership, signatures and four eyes.
-- Narrow only distribution state transitions. Registry signing/correction and
-- the independent eligibility checks for recipients keep their original rules.
CREATE FUNCTION tt.rbac_distribution_transition() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE allowed boolean;
BEGIN
    IF TG_OP='INSERT' THEN
        allowed := tt.rbac_allowed(NEW.prepared_by,NEW.organization_id,'distributions:prepare');
    ELSIF NEW.state='VALIDATED' THEN
        allowed := tt.rbac_allowed(NEW.validated_by,NEW.organization_id,'distributions:validate');
    ELSIF NEW.state='REVOKED' THEN
        allowed := tt.rbac_allowed(NEW.ended_by,NEW.organization_id,'distributions:validate');
    ELSIF NEW.state='FAILED' AND NEW.ended_by IS NOT NULL THEN
        allowed := (tt.distribution_actor_ok(NEW.organization_id,NEW.ended_by,'GESTIONNAIRE')
                    AND tt.rbac_allowed(NEW.ended_by,NEW.organization_id,'distributions:prepare'))
                OR (tt.distribution_actor_ok(NEW.organization_id,NEW.ended_by,'PROPRIETAIRE')
                    AND tt.rbac_allowed(NEW.ended_by,NEW.organization_id,'distributions:validate'));
    ELSE
        RETURN NULL; -- V14 permits system failure without an end-user.
    END IF;
    IF NOT allowed THEN RAISE EXCEPTION 'Distribution permission denied' USING ERRCODE='42501'; END IF;
    RETURN NULL;
END $$;
REVOKE ALL ON FUNCTION tt.rbac_distribution_transition() FROM PUBLIC;
CREATE TRIGGER distribution_permission AFTER INSERT OR UPDATE ON tt.distribution
    FOR EACH ROW EXECUTE FUNCTION tt.rbac_distribution_transition();

CREATE FUNCTION tt.rbac_download_link() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF NOT tt.rbac_allowed(NEW.created_by,NEW.organization_id,'copies:download') THEN
        RAISE EXCEPTION 'Download permission denied' USING ERRCODE='42501';
    END IF;
    RETURN NULL;
END $$;
REVOKE ALL ON FUNCTION tt.rbac_download_link() FROM PUBLIC;
CREATE TRIGGER download_permission AFTER INSERT ON tt.download_link
    FOR EACH ROW EXECUTE FUNCTION tt.rbac_download_link();

ALTER FUNCTION tt.consume_download(uuid,uuid,uuid,bytea,uuid) RENAME TO consume_download_authorized;
REVOKE ALL ON FUNCTION tt.consume_download_authorized(uuid,uuid,uuid,bytea,uuid) FROM tt_app,PUBLIC;
CREATE FUNCTION tt.consume_download(org uuid, actor uuid, target_copy uuid, token bytea, correlation uuid)
RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF NOT tt.rbac_allowed(actor,org,'copies:download') THEN RETURN NULL; END IF;
    RETURN tt.consume_download_authorized(org,actor,target_copy,token,correlation);
END $$;
REVOKE ALL ON FUNCTION tt.consume_download(uuid,uuid,uuid,bytea,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tt.consume_download(uuid,uuid,uuid,bytea,uuid) TO tt_app;
