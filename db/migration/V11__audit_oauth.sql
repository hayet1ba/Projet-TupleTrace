-- Dataset audit vocabulary is closed within its namespace. Existing event families remain valid.
ALTER TABLE tt.audit_event ADD CONSTRAINT dataset_event_kind CHECK
 (left(event_type,8) <> 'DATASET_' OR event_type IN ('DATASET_IMPORTED','DATASET_IMPORT_REJECTED'));
ALTER TABLE tt.oauth_interaction DROP CONSTRAINT oauth_interaction_scope_check,
 ADD CHECK (scope IN ('profile','mfa:revoke','mfa:revoke profile','audit:read','datasets:read','datasets:import'));

CREATE FUNCTION tt.oauth_audit_interaction(i uuid, kind text, correlation uuid)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE x tt.oauth_interaction;
BEGIN
 SELECT * INTO STRICT x FROM tt.oauth_interaction WHERE id=i;
 IF NOT ((kind='OAUTH_AUTHORIZATION_GRANTED' AND x.phase='ISSUED') OR
         (kind='OAUTH_AUTHORIZATION_DENIED' AND x.phase='DENIED') OR
         (kind='AUTHENTICATION_SUCCEEDED' AND x.phase='AUTHENTICATED')) THEN
   RAISE EXCEPTION 'Invalid interaction audit';
 END IF;
 PERFORM tt.append_audit_event(x.organization_id,x.subject,kind,correlation,i);
END $$;
REVOKE ALL ON FUNCTION tt.oauth_audit_interaction(uuid,text,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tt.oauth_audit_interaction(uuid,text,uuid) TO tt_app;

CREATE TABLE tt.interaction_budget(client_id text PRIMARY KEY, opened timestamptz NOT NULL, used integer NOT NULL);
REVOKE ALL ON tt.interaction_budget FROM PUBLIC,tt_app;
CREATE FUNCTION tt.consume_budget(bucket text, maximum integer) RETURNS boolean LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 INSERT INTO tt.interaction_budget AS b VALUES(bucket,clock_timestamp(),1)
 ON CONFLICT(client_id) DO UPDATE SET
 used=CASE WHEN b.opened+interval '1 minute'<=clock_timestamp() THEN 1 ELSE b.used+1 END,
 opened=CASE WHEN b.opened+interval '1 minute'<=clock_timestamp() THEN clock_timestamp() ELSE b.opened END
 WHERE b.used<maximum OR b.opened+interval '1 minute'<=clock_timestamp();
 RETURN FOUND;
END $$;
REVOKE ALL ON FUNCTION tt.consume_budget(text,integer) FROM PUBLIC;

CREATE FUNCTION tt.limit_interactions() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NOT tt.consume_budget('client:' || NEW.client_id,120) THEN
   RAISE EXCEPTION 'Interaction quota reached' USING ERRCODE='TT429';
 END IF;
 RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION tt.limit_interactions() FROM PUBLIC;
CREATE TRIGGER limit_interactions BEFORE INSERT ON tt.oauth_interaction FOR EACH ROW EXECUTE FUNCTION tt.limit_interactions();

CREATE FUNCTION tt.permit_oauth_post(route text) RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT CASE WHEN route IN ('/api/oauth/token','/api/oauth/interaction') THEN tt.consume_budget(route,600) ELSE false END
$$;
REVOKE ALL ON FUNCTION tt.permit_oauth_post(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tt.permit_oauth_post(text) TO tt_app;

-- Maintenance under the migrator; locks always precede cascading deletes.
CREATE FUNCTION tt.purge_interactions() RETURNS integer LANGUAGE sql SET search_path=pg_catalog,pg_temp AS $$
 WITH batch AS (SELECT i.id FROM tt.oauth_interaction i WHERE i.expires_at<statement_timestamp()-interval '24 hours'
 AND NOT EXISTS (SELECT FROM tt.oauth_code c WHERE c.interaction_id=i.id
 AND greatest(c.expires_at,c.consumed_at,c.token_expiry)>=statement_timestamp()-interval '24 hours')
 ORDER BY i.expires_at,i.id LIMIT 100 FOR UPDATE OF i SKIP LOCKED),
 removed AS (DELETE FROM tt.oauth_interaction i USING batch WHERE i.id=batch.id RETURNING i.id)
 SELECT count(*)::integer FROM removed
$$;
REVOKE ALL ON FUNCTION tt.purge_interactions() FROM PUBLIC;

-- SQL administration has no authenticated HTTP actor; target identifies the grantee.
CREATE FUNCTION tt.audit_role_grant() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF TG_OP='UPDATE' AND OLD IS NOT DISTINCT FROM NEW THEN RETURN NEW; END IF;
 IF tt.privileged_role(NEW.role_name) THEN
   PERFORM tt.append_audit_event(NEW.organization_id,NULL,'IAM_PRIVILEGED_ROLE_GRANTED',gen_random_uuid(),NEW.user_id);
 END IF;
 RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION tt.audit_role_grant() FROM PUBLIC;
CREATE TRIGGER audit_role_grant AFTER INSERT OR UPDATE ON tt.role_assignment
 FOR EACH ROW EXECUTE FUNCTION tt.audit_role_grant();

CREATE INDEX audit_org_page ON tt.audit_event(organization_id,sequence_no);
CREATE FUNCTION tt.audit_page(u uuid, org uuid, cursor_no bigint, page_size integer)
RETURNS SETOF tt.audit_event LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT e.* FROM tt.audit_event e WHERE e.organization_id=org AND e.sequence_no>cursor_no
 AND page_size BETWEEN 1 AND 100 AND cursor_no>=0 AND EXISTS
 (SELECT FROM tt.app_user a JOIN tt.organization o ON o.id=a.organization_id JOIN tt.role_assignment r
 ON r.user_id=a.id AND r.organization_id=o.id WHERE a.id=u AND o.id=org AND a.status='ACTIVE'
 AND o.status='ACTIVE' AND r.role_name='AUDITEUR')
 ORDER BY e.sequence_no LIMIT greatest(0,least(page_size,100))
$$;
REVOKE ALL ON FUNCTION tt.audit_page(uuid,uuid,bigint,integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tt.audit_page(uuid,uuid,bigint,integer) TO tt_app;
