CREATE FUNCTION tt.append_audit_event_internal(org uuid, actor uuid, kind text, correlation uuid, target uuid)
RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    next_seq bigint;
    prev bytea;
    stamp timestamptz;
    payload bytea;
BEGIN
    -- Le prochain maillon est choisi après le verrou, détenu jusqu'au commit.
    LOCK TABLE tt.audit_event IN SHARE ROW EXCLUSIVE MODE;
    SELECT sequence_no + 1, event_hash INTO next_seq, prev
      FROM tt.audit_event ORDER BY sequence_no DESC LIMIT 1;
    IF NOT FOUND THEN
        next_seq := 1;
        prev := decode(repeat('00', 32), 'hex');
    END IF;
    stamp := clock_timestamp();
    -- Les champs binaires ont une taille fixe. Un champ nullable porte un octet de présence.
    payload := prev || int8send(next_seq) || timestamptz_send(stamp)
        || coalesce(decode('01','hex') || uuid_send(org), decode('00','hex'))
        || coalesce(decode('01','hex') || uuid_send(actor), decode('00','hex'))
        || uuid_send(correlation)
        || coalesce(decode('01','hex') || uuid_send(target), decode('00','hex'))
        || convert_to(kind, 'UTF8');
    INSERT INTO tt.audit_event
        (sequence_no, occurred_at, organization_id, actor_id, event_type, correlation_id,
         target_id, previous_hash, event_hash)
    VALUES (next_seq, stamp, org, actor, kind, correlation, target, prev, sha256(payload));
END;
$$;

REVOKE ALL ON FUNCTION tt.append_audit_event_internal(uuid,uuid,text,uuid,uuid) FROM PUBLIC,tt_app;

-- The generic audit API has no authority to emit declaration markers.
CREATE OR REPLACE FUNCTION tt.append_audit_event(org uuid, actor uuid, kind text, correlation uuid, target uuid)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF kind = 'RBAC_PERMISSION_DECLARED' THEN
        RAISE EXCEPTION 'Policy declaration cannot be recorded through the generic audit API' USING ERRCODE='42501';
    END IF;
    PERFORM tt.append_audit_event_internal(org,actor,kind,correlation,target);
END $$;

CREATE UNIQUE INDEX rbac_declaration_one_per_binding ON tt.audit_event(target_id)
    WHERE event_type='RBAC_PERMISSION_DECLARED';

CREATE FUNCTION tt.rbac_verify_declaration_marker() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF session_user <> 'tt_migrator' OR pg_trigger_depth() <> 2
       OR NEW.organization_id IS NOT NULL OR NEW.actor_id IS NOT NULL
       OR NOT EXISTS (SELECT FROM tt.rbac_role_permission
                      WHERE id=NEW.target_id AND role_name='ENQUETEUR'
                        AND permission='investigations:run' AND NOT enabled) THEN
        RAISE EXCEPTION 'Policy declaration marker has no authorized binding' USING ERRCODE='42501';
    END IF;
    RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION tt.rbac_verify_declaration_marker() FROM PUBLIC,tt_app;
CREATE TRIGGER rbac_verify_declaration_marker BEFORE INSERT ON tt.audit_event
    FOR EACH ROW WHEN (NEW.event_type='RBAC_PERMISSION_DECLARED')
    EXECUTE FUNCTION tt.rbac_verify_declaration_marker();

CREATE OR REPLACE FUNCTION tt.rbac_audit_change() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF session_user <> 'tt_migrator'
           OR (NEW.role_name,NEW.permission,NEW.enabled,NEW.change_correlation)
              IS DISTINCT FROM ('ENQUETEUR'::text,'investigations:run'::text,false,NULL::uuid) THEN
            RAISE EXCEPTION 'Policy declaration denied' USING ERRCODE='42501';
        END IF;
        RETURN NEW;
    END IF;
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
CREATE FUNCTION tt.rbac_record_declaration() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    PERFORM tt.append_audit_event_internal(NULL,NULL,'RBAC_PERMISSION_DECLARED',gen_random_uuid(),NEW.id);
    RETURN NULL;
END $$;
REVOKE ALL ON FUNCTION tt.rbac_record_declaration() FROM PUBLIC,tt_app;
CREATE TRIGGER rbac_record_declaration AFTER INSERT ON tt.rbac_role_permission
    FOR EACH ROW EXECUTE FUNCTION tt.rbac_record_declaration();

INSERT INTO tt.rbac_permission(name) VALUES ('investigations:run');
DO $$
DECLARE binding uuid; correlation uuid;
BEGIN
    INSERT INTO tt.rbac_role_permission(role_name,permission,enabled)
        VALUES ('ENQUETEUR','investigations:run',false) RETURNING id INTO binding;
    SELECT a.correlation_id INTO STRICT correlation FROM tt.audit_event a
        WHERE a.event_type='RBAC_PERMISSION_DECLARED' AND a.target_id=binding;
    PERFORM tt.rbac_set_permission('ENQUETEUR','investigations:run',true,correlation);
END $$;

ALTER TABLE tt.oauth_interaction
    DROP CONSTRAINT oauth_interaction_scope_check,
    ADD CONSTRAINT oauth_interaction_scope_check CHECK (scope IN (
        'profile','mfa:revoke','mfa:revoke profile','audit:read',
        'datasets:read','datasets:import','datasets:protect','iam:admin','iam:recovery',
        'recipients:manage','distributions:prepare','distributions:validate','copies:download',
        'organizations:read','investigations:run'
    ));

-- Recheck the organization grant under lock at the actual consent POST.
-- Keep the session, factor and interaction checks introduced in V9 and V13.
CREATE OR REPLACE FUNCTION tt.oauth_issue(i uuid, binding bytea, digest bytea)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE x tt.oauth_interaction; t timestamptz;
BEGIN
    SELECT * INTO x FROM tt.oauth_interaction WHERE id=i AND browser_hash=binding FOR UPDATE;
    t := clock_timestamp();
    IF NOT FOUND OR x.phase <> 'AUTHENTICATED' OR x.expires_at <= t
       OR NOT tt.oauth_member(x.subject,x.organization_id,x.factor_id,x.factor_time)
       OR NOT tt.iam_session_current(x.subject,x.created_at) THEN RETURN false; END IF;
    IF x.scope = 'organizations:read' THEN
        IF x.factor_id IS NULL OR x.used_recovery
           OR NOT tt.rbac_allowed(x.subject,x.organization_id,'organizations:read') THEN RETURN false; END IF;
        t := clock_timestamp();
        IF x.expires_at <= t THEN RETURN false; END IF;
    ELSIF x.scope = 'investigations:run' THEN
        IF x.used_recovery
           OR NOT tt.rbac_allowed(x.subject,x.organization_id,'investigations:run')
           OR NOT EXISTS (SELECT FROM tt.role_assignment WHERE user_id=x.subject
                          AND organization_id=x.organization_id AND role_name='ENQUETEUR' FOR SHARE)
           THEN RETURN false; END IF;
        t := clock_timestamp();
        IF x.expires_at <= t
           OR NOT tt.oauth_member(x.subject,x.organization_id,x.factor_id,x.factor_time)
           OR NOT tt.iam_session_current(x.subject,x.created_at) THEN RETURN false; END IF;
    END IF;
    INSERT INTO tt.oauth_code(interaction_id,code_hash,issued_at,expires_at)
        VALUES(i,digest,t,t+interval '60 seconds');
    UPDATE tt.oauth_interaction SET phase='ISSUED' WHERE id=i;
    RETURN true;
END $$;
