-- The runtime cannot read oauth_code or oauth_interaction. Expose only a decision.
-- NULL scope is reserved for local legacy tokens, '' is an OAuth grant without scope.
CREATE FUNCTION tt.iam_token_current(token uuid, subject_id uuid, org uuid, expiry timestamptz,
    granted_scope text, factor uuid, strong_at timestamptz, recovered boolean)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    SELECT EXISTS (
        SELECT FROM tt.app_user u JOIN tt.organization o ON o.id=u.organization_id
        WHERE u.id=subject_id AND u.status='ACTIVE' AND o.status='ACTIVE'
          AND expiry > statement_timestamp()
          AND NOT EXISTS (SELECT FROM tt.revoked_access_token r WHERE r.token_id=token)
          AND CASE WHEN granted_scope IS NULL THEN
              -- An organization-less key probe is never accepted by AccountAuthentication.
              (org IS NULL OR (org=o.id AND tt.oauth_member(u.id,org,factor,strong_at)))
              AND NOT recovered
              AND (u.sessions_revoked_at IS NULL OR expiry-interval '15 minutes' > u.sessions_revoked_at)
          ELSE EXISTS (
              SELECT FROM tt.oauth_code c JOIN tt.oauth_interaction i ON i.id=c.interaction_id
              WHERE c.token_id=token AND c.consumed_at IS NOT NULL AND c.token_expiry=expiry
                AND i.phase='ISSUED' AND i.subject=u.id AND i.organization_id=org AND org=o.id
                AND coalesce(i.scope,'')=granted_scope
                AND i.factor_id IS NOT DISTINCT FROM factor
                AND i.factor_time IS NOT DISTINCT FROM strong_at
                AND i.used_recovery=recovered
                AND (NOT recovered OR (factor IS NOT NULL AND granted_scope='profile'
                    AND NOT EXISTS (SELECT FROM tt.role_assignment r
                        WHERE r.user_id=u.id AND tt.privileged_role(r.role_name))))
                AND (u.sessions_revoked_at IS NULL OR i.created_at > u.sessions_revoked_at)
                AND tt.oauth_member(u.id,org,factor,strong_at)
          ) END
    )
$$;
REVOKE ALL ON FUNCTION tt.iam_token_current(uuid,uuid,uuid,timestamptz,text,uuid,timestamptz,boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tt.iam_token_current(uuid,uuid,uuid,timestamptz,text,uuid,timestamptz,boolean) TO tt_app;
