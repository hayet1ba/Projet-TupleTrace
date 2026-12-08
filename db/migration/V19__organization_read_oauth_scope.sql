ALTER TABLE tt.oauth_interaction
    DROP CONSTRAINT oauth_interaction_scope_check,
    ADD CONSTRAINT oauth_interaction_scope_check CHECK (scope IN (
        'profile','mfa:revoke','mfa:revoke profile','audit:read',
        'datasets:read','datasets:import','datasets:protect','iam:admin','iam:recovery',
        'recipients:manage','distributions:prepare','distributions:validate','copies:download',
        'organizations:read'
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
    END IF;
    INSERT INTO tt.oauth_code(interaction_id,code_hash,issued_at,expires_at)
        VALUES(i,digest,t,t+interval '60 seconds');
    UPDATE tt.oauth_interaction SET phase='ISSUED' WHERE id=i;
    RETURN true;
END $$;
