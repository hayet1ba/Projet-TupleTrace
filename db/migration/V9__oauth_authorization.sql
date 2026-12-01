-- The authorization server owns these rows. tt_app uses only the functions below.
CREATE TABLE tt.oauth_interaction (
    id uuid PRIMARY KEY,
    browser_hash bytea NOT NULL CHECK (octet_length(browser_hash) = 32),
    client_id text COLLATE "C" NOT NULL CHECK (client_id ~ '^[A-Za-z0-9._~-]{1,128}$'),
    redirect_uri text COLLATE "C" NOT NULL CHECK (length(redirect_uri) BETWEEN 1 AND 2048
        AND redirect_uri ~ '^https://[^/@?#*]+(/[^?#*]*)?$' AND redirect_uri !~ '[^!-~]'),
    challenge text COLLATE "C" NOT NULL CHECK (challenge ~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$'),
    -- S256 is the only supported method. NULL scope grants no implicit permission.
    state text NOT NULL CHECK (length(state) BETWEEN 1 AND 512 AND state COLLATE "C" !~ '[^ -~]'),
    scope text COLLATE "C" CHECK (scope IN ('profile','mfa:revoke','mfa:revoke profile')),
    phase text NOT NULL DEFAULT 'PENDING' CHECK (phase IN ('PENDING','AUTHENTICATED','DENIED','ISSUED')),
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL CHECK (expires_at = created_at + interval '5 minutes'),
    subject uuid REFERENCES tt.app_user,
    organization_id uuid REFERENCES tt.organization,
    authenticated_at timestamptz,
    factor_id uuid,
    factor_time timestamptz,
    CHECK ((subject IS NULL) = (organization_id IS NULL) AND (subject IS NULL) = (authenticated_at IS NULL)),
    CHECK ((factor_id IS NULL) = (factor_time IS NULL) AND (factor_id IS NULL OR subject IS NOT NULL)),
    CHECK ((phase <> 'PENDING' OR subject IS NULL)
       AND (phase NOT IN ('AUTHENTICATED','ISSUED') OR subject IS NOT NULL))
);
CREATE INDEX oauth_interaction_expiry ON tt.oauth_interaction(expires_at);

CREATE TABLE tt.oauth_code (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    interaction_id uuid NOT NULL UNIQUE REFERENCES tt.oauth_interaction ON DELETE CASCADE,
    code_hash bytea NOT NULL UNIQUE CHECK (octet_length(code_hash) = 32),
    issued_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL CHECK (expires_at = issued_at + interval '60 seconds'),
    token_id uuid UNIQUE,
    token_expiry timestamptz,
    CHECK ((token_id IS NULL) = (token_expiry IS NULL) AND (token_id IS NULL OR consumed_at IS NOT NULL)),
    consumed_at timestamptz CHECK (consumed_at >= issued_at AND consumed_at < expires_at)
);
CREATE INDEX oauth_code_expiry ON tt.oauth_code(expires_at);
REVOKE ALL ON tt.oauth_interaction, tt.oauth_code FROM PUBLIC, tt_app;

CREATE FUNCTION tt.oauth_begin(i uuid, binding bytea, client text, uri text, pkce text, client_state text, requested text)
RETURNS void LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    INSERT INTO tt.oauth_interaction(id,browser_hash,client_id,redirect_uri,challenge,state,scope,created_at,expires_at)
    SELECT i,binding,client,uri,pkce,client_state,requested,t,t + interval '5 minutes' FROM clock_timestamp() AS t
$$;

CREATE FUNCTION tt.oauth_view(i uuid, binding bytea)
RETURNS TABLE(client_id text,redirect_uri text,state text,scope text,phase text)
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    SELECT x.client_id,x.redirect_uri,x.state,x.scope,x.phase FROM tt.oauth_interaction x
    WHERE x.id=i AND x.browser_hash=binding AND x.expires_at > clock_timestamp()
$$;

-- Evaluate live IAM membership and the same factor/privileged-role rule as AccountAuthentication.
-- Separate FKs preserve historical identity without preventing an IAM organization transfer.
CREATE FUNCTION tt.oauth_member(u uuid, org uuid, factor uuid, strong_at timestamptz)
RETURNS boolean LANGUAGE sql SET search_path=pg_catalog,pg_temp AS $$
    SELECT EXISTS (
        SELECT FROM tt.app_user a JOIN tt.organization o ON o.id=a.organization_id
        LEFT JOIN tt.totp_status f ON f.user_id=a.id
        WHERE a.id=u AND o.id=org AND a.status='ACTIVE' AND o.status='ACTIVE'
          AND ((factor IS NOT NULL AND f.active AND f.factor_id=factor AND strong_at <= clock_timestamp())
            OR (factor IS NULL AND strong_at IS NULL AND f.factor_id IS NULL AND NOT EXISTS (
                SELECT FROM tt.role_assignment r WHERE r.user_id=u AND r.organization_id=org
                AND tt.privileged_role(r.role_name)))))
$$;

CREATE FUNCTION tt.oauth_authenticate(i uuid, binding bytea, u uuid, org uuid, factor uuid, strong_at timestamptz)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE x tt.oauth_interaction; t timestamptz;
BEGIN
    SELECT * INTO x FROM tt.oauth_interaction WHERE id=i AND browser_hash=binding FOR UPDATE;
    t := clock_timestamp();
    IF NOT FOUND OR x.phase <> 'PENDING' OR x.expires_at <= t
       OR (strong_at IS NOT NULL AND (strong_at < date_trunc('second',x.created_at) OR strong_at > t))
       OR NOT tt.oauth_member(u,org,factor,strong_at) THEN RETURN false; END IF;
    UPDATE tt.oauth_interaction SET phase='AUTHENTICATED',subject=u,organization_id=org,
        authenticated_at=t,factor_id=factor,factor_time=strong_at WHERE id=i;
    RETURN true;
END
$$;

CREATE FUNCTION tt.oauth_deny(i uuid, binding bytea)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    PERFORM FROM tt.oauth_interaction WHERE id=i AND browser_hash=binding FOR UPDATE;
    UPDATE tt.oauth_interaction SET phase='DENIED' WHERE id=i AND browser_hash=binding
        AND phase IN ('PENDING','AUTHENTICATED') AND expires_at > clock_timestamp();
    RETURN FOUND;
END
$$;

-- Approval and creation are one statement from the caller's perspective.
CREATE FUNCTION tt.oauth_issue(i uuid, binding bytea, digest bytea)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE x tt.oauth_interaction; t timestamptz;
BEGIN
    SELECT * INTO x FROM tt.oauth_interaction WHERE id=i AND browser_hash=binding FOR UPDATE;
    t := clock_timestamp();
    IF NOT FOUND OR x.phase <> 'AUTHENTICATED' OR x.expires_at <= t
       OR NOT tt.oauth_member(x.subject,x.organization_id,x.factor_id,x.factor_time) THEN RETURN false; END IF;
    INSERT INTO tt.oauth_code(interaction_id,code_hash,issued_at,expires_at) VALUES(i,digest,t,t+interval '60 seconds');
    UPDATE tt.oauth_interaction SET phase='ISSUED' WHERE id=i;
    RETURN true;
END
$$;

-- Probe and finish both check the bindings under the same row lock. The second
-- decision takes a fresh wall-clock reading even after a lock wait or Java pause.
CREATE FUNCTION tt.oauth_exchange(digest bytea, client text, uri text, derived text, finish boolean)
RETURNS TABLE(outcome text, code_id uuid, challenge text, subject uuid, organization_id uuid,
              scope text, authenticated_at timestamptz, factor_id uuid, factor_time timestamptz)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE c tt.oauth_code; x tt.oauth_interaction; t timestamptz;
BEGIN
    SELECT * INTO c FROM tt.oauth_code WHERE code_hash=digest FOR UPDATE;
    IF NOT FOUND THEN outcome := 'UNKNOWN'; RETURN NEXT; RETURN; END IF;
    SELECT * INTO STRICT x FROM tt.oauth_interaction WHERE id=c.interaction_id;
    IF x.client_id IS DISTINCT FROM client THEN outcome := 'WRONG_CLIENT';
    ELSIF x.redirect_uri IS DISTINCT FROM uri THEN outcome := 'WRONG_REDIRECT';
    ELSIF x.challenge IS DISTINCT FROM derived THEN outcome := 'WRONG_VERIFIER';
    ELSIF c.consumed_at IS NOT NULL THEN outcome := 'REUSED'; code_id := c.id;
    ELSIF x.phase <> 'ISSUED' OR NOT tt.oauth_member(x.subject,x.organization_id,x.factor_id,x.factor_time)
        THEN outcome := 'INACTIVE';
    ELSE
        t := clock_timestamp();
        IF c.expires_at <= t THEN outcome := 'EXPIRED';
        ELSE
            IF finish THEN UPDATE tt.oauth_code SET consumed_at=t WHERE id=c.id; END IF;
            outcome := 'VALID'; code_id := c.id; challenge := x.challenge; subject := x.subject;
            organization_id := x.organization_id; scope := x.scope; authenticated_at := x.authenticated_at;
            factor_id := x.factor_id; factor_time := x.factor_time;
        END IF;
    END IF;
    RETURN NEXT;
END
$$;

-- Only the transaction which consumed a code should attach the signed token before commit.
CREATE FUNCTION tt.oauth_attach(c uuid, token uuid, expiry timestamptz)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    UPDATE tt.oauth_code SET token_id=token,token_expiry=expiry WHERE id=c AND consumed_at IS NOT NULL
        AND token_id IS NULL AND token IS NOT NULL AND expiry > clock_timestamp();
    RETURN FOUND;
END
$$;

CREATE FUNCTION tt.oauth_revoke_replay(c uuid)
RETURNS void LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    SELECT tt.logout_token(token_id,token_expiry) FROM tt.oauth_code WHERE id=c
        AND consumed_at IS NOT NULL AND token_id IS NOT NULL AND token_expiry > clock_timestamp()
$$;
REVOKE ALL ON FUNCTION tt.oauth_attach(uuid,uuid,timestamptz),tt.oauth_revoke_replay(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tt.oauth_attach(uuid,uuid,timestamptz),tt.oauth_revoke_replay(uuid) TO tt_app;

REVOKE ALL ON FUNCTION tt.oauth_member(uuid,uuid,uuid,timestamptz) FROM PUBLIC;
REVOKE ALL ON FUNCTION tt.oauth_begin(uuid,bytea,text,text,text,text,text), tt.oauth_view(uuid,bytea),
    tt.oauth_authenticate(uuid,bytea,uuid,uuid,uuid,timestamptz), tt.oauth_deny(uuid,bytea),
    tt.oauth_issue(uuid,bytea,bytea), tt.oauth_exchange(bytea,text,text,text,boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tt.oauth_begin(uuid,bytea,text,text,text,text,text), tt.oauth_view(uuid,bytea),
    tt.oauth_authenticate(uuid,bytea,uuid,uuid,uuid,timestamptz), tt.oauth_deny(uuid,bytea),
    tt.oauth_issue(uuid,bytea,bytea), tt.oauth_exchange(bytea,text,text,text,boolean) TO tt_app;
