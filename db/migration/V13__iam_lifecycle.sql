-- V12 is reserved for the dataset team. Deploy only after the coordinated V12.
DO $$ BEGIN
 IF NOT EXISTS (SELECT FROM tt.flyway_schema_history WHERE version='12' AND success) THEN
   RAISE EXCEPTION 'V12 must be applied before V13';
 END IF;
END $$;
ALTER TABLE tt.audit_event DROP CONSTRAINT dataset_event_kind,
 ADD CONSTRAINT dataset_event_kind CHECK (left(event_type,8)<>'DATASET_' OR event_type IN
 ('DATASET_IMPORTED','DATASET_IMPORT_REJECTED','DATASET_PROTECTED','DATASET_PROTECTION_REFUSED'));
ALTER TABLE tt.oauth_interaction ADD COLUMN used_recovery boolean NOT NULL DEFAULT false;
ALTER TABLE tt.app_user ADD COLUMN sessions_revoked_at timestamptz;
CREATE TABLE tt.iam_ticket (
    subject uuid NOT NULL REFERENCES tt.app_user ON DELETE CASCADE,
    org uuid NOT NULL REFERENCES tt.organization,
    purpose text NOT NULL CHECK (purpose IN ('invite','reset','recovery')),
    digest bytea PRIMARY KEY CHECK (octet_length(digest)=32),
    expires_at timestamptz NOT NULL,
    factor uuid
);
CREATE INDEX iam_ticket_subject ON tt.iam_ticket(subject,purpose);
REVOKE ALL ON tt.iam_ticket FROM PUBLIC,tt_app;

ALTER TABLE tt.oauth_interaction DROP CONSTRAINT oauth_interaction_scope_check,
 ADD CHECK(scope IN ('profile','mfa:revoke','mfa:revoke profile','audit:read','datasets:read','datasets:import','datasets:protect','iam:admin','iam:recovery'));

-- The caller supplies only server-verified token evidence. Lock the actor and current role until commit.
CREATE FUNCTION tt.iam_strong(u uuid,o uuid,f uuid,t timestamptz) RETURNS boolean
LANGUAGE sql SET search_path=pg_catalog,pg_temp AS $$
 SELECT EXISTS(SELECT FROM tt.app_user a JOIN tt.organization org ON org.id=a.organization_id
 JOIN tt.totp_factor m ON m.user_id=a.id WHERE a.id=u AND org.id=o AND a.status='ACTIVE'
 AND org.status='ACTIVE' AND m.factor_id=f AND m.last_step IS NOT NULL
 AND t BETWEEN clock_timestamp()-interval '5 minutes' AND clock_timestamp()
 AND (a.sessions_revoked_at IS NULL OR t>a.sessions_revoked_at) FOR SHARE OF a,org,m)
$$;

CREATE FUNCTION tt.iam_admin(actor uuid,o uuid,f uuid,t timestamptz,action text,target uuid,mail text,
 role_value text,d bytea,c uuid) RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE victim uuid; kind text;
BEGIN
 IF NOT tt.iam_strong(actor,o,f,t) THEN RETURN false; END IF;
 PERFORM FROM tt.role_assignment WHERE user_id=actor AND organization_id=o AND role_name='ADMINISTRATEUR' FOR SHARE;
 IF NOT FOUND THEN RETURN false; END IF;
 IF action IN ('invite','grant','remove') AND (role_value IS NULL OR role_value NOT IN
 ('GESTIONNAIRE','DESTINATAIRE','ENQUETEUR')) THEN RETURN false; END IF;
 IF action='invite' THEN
   INSERT INTO tt.app_user(organization_id,email) VALUES(o,lower(btrim(mail))) ON CONFLICT(email) DO NOTHING RETURNING id INTO victim;
   IF victim IS NULL THEN
     SELECT u.id INTO victim FROM tt.app_user u WHERE u.organization_id=o AND u.email=lower(btrim(mail))
       AND u.status='INVITED' AND EXISTS(SELECT FROM tt.role_assignment r WHERE r.user_id=u.id AND r.role_name=role_value)
       AND NOT EXISTS(SELECT FROM tt.role_assignment r WHERE r.user_id=u.id AND tt.privileged_role(r.role_name)) FOR UPDATE;
     IF victim IS NULL THEN RETURN false; END IF;
     DELETE FROM tt.iam_ticket WHERE subject=victim AND purpose='invite';
   ELSE
     INSERT INTO tt.role_assignment(organization_id,user_id,role_name) VALUES(o,victim,role_value);
   END IF;
   INSERT INTO tt.iam_ticket VALUES(victim,o,'invite',d,clock_timestamp()+interval '24 hours',NULL);
   kind:='IAM_ACCOUNT_INVITED';
 ELSE
   SELECT id INTO victim FROM tt.app_user WHERE id=target AND organization_id=o AND id<>actor FOR UPDATE;
   IF victim IS NULL OR EXISTS(SELECT FROM tt.role_assignment WHERE user_id=victim AND tt.privileged_role(role_name))
   THEN RETURN false; END IF;
   CASE action
   WHEN 'grant' THEN INSERT INTO tt.role_assignment(organization_id,user_id,role_name) VALUES(o,victim,role_value)
     ON CONFLICT DO NOTHING; kind:='IAM_ROLE_GRANTED';
   WHEN 'remove' THEN DELETE FROM tt.role_assignment WHERE user_id=victim AND role_name=role_value; kind:='IAM_ROLE_REMOVED';
   WHEN 'suspend' THEN UPDATE tt.app_user SET status='SUSPENDED' WHERE id=victim; kind:='IAM_ACCOUNT_SUSPENDED';
   WHEN 'revoke' THEN kind:='IAM_SESSIONS_REVOKED';
   ELSE RETURN false;
   END CASE;
   UPDATE tt.app_user SET sessions_revoked_at=clock_timestamp() WHERE id=victim;
   DELETE FROM tt.iam_ticket WHERE subject=victim;
 END IF;
 PERFORM tt.append_audit_event(o,actor,kind,c,victim);
 RETURN true;
END $$;

CREATE FUNCTION tt.iam_session_current(u uuid,started timestamptz) RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT EXISTS(SELECT FROM tt.app_user WHERE id=u AND status='ACTIVE'
 AND (sessions_revoked_at IS NULL OR started>sessions_revoked_at) FOR SHARE)
$$;
REVOKE ALL ON FUNCTION tt.iam_session_current(uuid,timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tt.iam_session_current(uuid,timestamptz) TO tt_app;

-- A pre-revocation authorization interaction cannot mint a fresh code after a reset,
-- suspension, or role change. The exchange gate remains as a second independent check.
CREATE OR REPLACE FUNCTION tt.oauth_issue(i uuid, binding bytea, digest bytea)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE x tt.oauth_interaction; t timestamptz;
BEGIN
    SELECT * INTO x FROM tt.oauth_interaction WHERE id=i AND browser_hash=binding FOR UPDATE;
    t := clock_timestamp();
    IF NOT FOUND OR x.phase <> 'AUTHENTICATED' OR x.expires_at <= t
       OR NOT tt.oauth_member(x.subject,x.organization_id,x.factor_id,x.factor_time)
       OR NOT tt.iam_session_current(x.subject,x.created_at) THEN RETURN false; END IF;
    INSERT INTO tt.oauth_code(interaction_id,code_hash,issued_at,expires_at)
        VALUES(i,digest,t,t+interval '60 seconds');
    UPDATE tt.oauth_interaction SET phase='ISSUED' WHERE id=i;
    RETURN true;
END $$;

CREATE FUNCTION tt.iam_admit_reset(peer inet) RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT CASE WHEN tt.consume_budget('iam-reset-intake',120) THEN tt.consume_budget('iam-reset-ip:'||host(peer),5) ELSE false END
$$;

CREATE FUNCTION tt.iam_admit_redeem(peer inet) RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT CASE WHEN tt.consume_budget('iam-redeem',120) THEN tt.consume_budget('iam-redeem-ip:'||host(peer),10) ELSE false END
$$;
REVOKE ALL ON FUNCTION tt.iam_admit_redeem(inet) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tt.iam_admit_redeem(inet) TO tt_app;

CREATE FUNCTION tt.iam_ticket_ready(p text,d bytea) RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT EXISTS(SELECT FROM tt.iam_ticket WHERE digest=d AND purpose=p AND p IN ('invite','reset')
 AND expires_at>clock_timestamp())
$$;

CREATE FUNCTION tt.iam_mark_recovery(i uuid,binding bytea) RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 WITH marked AS (UPDATE tt.oauth_interaction SET used_recovery=true WHERE id=i AND browser_hash=binding
 AND phase='AUTHENTICATED' AND scope IS NOT DISTINCT FROM 'profile' RETURNING id)
 SELECT EXISTS(SELECT FROM marked)
$$;

CREATE FUNCTION tt.iam_code_evidence(code uuid) RETURNS TABLE(current_grant boolean,recovered boolean)
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT u.status='ACTIVE' AND (u.sessions_revoked_at IS NULL OR i.created_at>u.sessions_revoked_at)
 AND (NOT i.used_recovery OR NOT EXISTS(SELECT FROM tt.role_assignment r WHERE r.user_id=u.id AND tt.privileged_role(r.role_name))),
 i.used_recovery
 FROM tt.oauth_code c JOIN tt.oauth_interaction i ON i.id=c.interaction_id JOIN tt.app_user u ON u.id=i.subject
 WHERE c.id=code FOR SHARE OF u
$$;
REVOKE ALL ON FUNCTION tt.iam_admit_reset(inet),tt.iam_ticket_ready(text,bytea),
 tt.iam_mark_recovery(uuid,bytea),tt.iam_code_evidence(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tt.iam_admit_reset(inet),tt.iam_ticket_ready(text,bytea),
 tt.iam_mark_recovery(uuid,bytea),tt.iam_code_evidence(uuid) TO tt_app;

CREATE FUNCTION tt.iam_reset_request(mail text,d bytea,c uuid) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE a tt.app_user;
BEGIN
 IF NOT tt.consume_budget('iam-reset',60) THEN RETURN false; END IF;
 SELECT u.* INTO a FROM tt.app_user u JOIN tt.organization o ON o.id=u.organization_id
 WHERE u.email=lower(btrim(mail)) AND u.status='ACTIVE' AND o.status='ACTIVE' FOR UPDATE OF u;
 IF NOT FOUND THEN RETURN false; END IF;
 IF NOT tt.consume_budget('iam-reset:'||a.id,1) THEN RETURN false; END IF;
 DELETE FROM tt.iam_ticket WHERE subject=a.id AND purpose='reset';
 INSERT INTO tt.iam_ticket VALUES(a.id,a.organization_id,'reset',d,clock_timestamp()+interval '15 minutes',NULL);
 PERFORM tt.append_audit_event(a.organization_id,NULL,'IAM_RESET_REQUESTED',c,a.id);
 RETURN true;
END $$;

CREATE FUNCTION tt.iam_redeem(p text,d bytea,s bytea,v bytea,c uuid) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE a tt.app_user;
BEGIN
 IF p IS NULL OR p NOT IN ('invite','reset') THEN RETURN false; END IF;
 SELECT u.* INTO a FROM tt.iam_ticket k JOIN tt.app_user u ON u.id=k.subject AND u.organization_id=k.org
 JOIN tt.organization o ON o.id=k.org WHERE k.digest=d AND k.purpose=p AND o.status='ACTIVE'
 AND u.status=CASE p WHEN 'invite' THEN 'INVITED' ELSE 'ACTIVE' END FOR UPDATE OF u FOR SHARE OF o;
 IF NOT FOUND THEN RETURN false; END IF;
 DELETE FROM tt.iam_ticket WHERE digest=d AND subject=a.id AND org=a.organization_id AND purpose=p AND expires_at>clock_timestamp();
 IF NOT FOUND THEN RETURN false; END IF;
 IF p='invite' THEN
   INSERT INTO tt.password_credential(user_id,salt,verifier) VALUES(a.id,s,v);
 ELSE
   UPDATE tt.password_credential SET salt=s,verifier=v WHERE user_id=a.id;
   IF NOT FOUND THEN RAISE EXCEPTION 'Missing credential'; END IF;
 END IF;
 UPDATE tt.app_user SET status='ACTIVE',sessions_revoked_at=clock_timestamp() WHERE id=a.id;
 DELETE FROM tt.iam_ticket WHERE subject=a.id;
 PERFORM tt.append_audit_event(a.organization_id,NULL,CASE p WHEN 'invite' THEN 'IAM_ACCOUNT_ACTIVATED' ELSE 'IAM_PASSWORD_RESET' END,c,a.id);
 RETURN true;
END $$;

CREATE FUNCTION tt.iam_recovery_rotate(u uuid,o uuid,f uuid,t timestamptz,ds bytea[],c uuid) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 PERFORM FROM tt.app_user WHERE id=u FOR UPDATE;
 IF NOT tt.iam_strong(u,o,f,t) OR cardinality(ds) IS DISTINCT FROM 8 OR EXISTS
 (SELECT FROM tt.role_assignment WHERE user_id=u AND tt.privileged_role(role_name)) THEN RETURN false; END IF;
 DELETE FROM tt.iam_ticket WHERE subject=u AND purpose='recovery';
 INSERT INTO tt.iam_ticket SELECT u,o,'recovery',d,clock_timestamp()+interval '90 days',f FROM unnest(ds) d;
 PERFORM tt.append_audit_event(o,u,'IAM_RECOVERY_RENEWED',c,f);
 RETURN true;
END $$;

CREATE FUNCTION tt.iam_recover(u uuid,o uuid,d bytea,c uuid) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE f uuid;
BEGIN
 IF NOT tt.consume_budget('iam-recovery:'||u,5) THEN RETURN NULL; END IF;
 PERFORM FROM tt.app_user WHERE id=u AND organization_id=o AND status='ACTIVE' FOR UPDATE;
 IF NOT FOUND OR EXISTS(SELECT FROM tt.role_assignment WHERE user_id=u AND tt.privileged_role(role_name))
 THEN RETURN NULL; END IF;
 DELETE FROM tt.iam_ticket k USING tt.totp_factor m,tt.organization g WHERE k.digest=d AND k.subject=u AND k.org=o
 AND g.id=o AND g.status='ACTIVE' AND k.purpose='recovery' AND k.expires_at>clock_timestamp()
 AND m.user_id=u AND m.factor_id=k.factor AND m.last_step IS NOT NULL RETURNING k.factor INTO f;
 IF FOUND THEN PERFORM tt.append_audit_event(o,u,'IAM_RECOVERY_CONSUMED',c,f); END IF;
 RETURN f;
END $$;
REVOKE ALL ON FUNCTION tt.iam_strong(uuid,uuid,uuid,timestamptz),tt.iam_admin(uuid,uuid,uuid,timestamptz,text,uuid,text,text,bytea,uuid),
 tt.iam_reset_request(text,bytea,uuid),tt.iam_redeem(text,bytea,bytea,bytea,uuid),tt.iam_recovery_rotate(uuid,uuid,uuid,timestamptz,bytea[],uuid),
 tt.iam_recover(uuid,uuid,bytea,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tt.iam_admin(uuid,uuid,uuid,timestamptz,text,uuid,text,text,bytea,uuid),
 tt.iam_reset_request(text,bytea,uuid),tt.iam_redeem(text,bytea,bytea,bytea,uuid),tt.iam_recovery_rotate(uuid,uuid,uuid,timestamptz,bytea[],uuid),
 tt.iam_recover(uuid,uuid,bytea,uuid) TO tt_app;
