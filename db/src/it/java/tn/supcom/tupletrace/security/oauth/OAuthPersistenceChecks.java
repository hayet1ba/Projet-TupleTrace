package tn.supcom.tupletrace.security.oauth;

import tn.supcom.tupletrace.security.PasswordAccounts;
import tn.supcom.tupletrace.security.TotpFactor;

import java.sql.Connection;
import java.sql.SQLException;
import java.time.Duration;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;

/** Invoked by PostgresIT after migration of its empty, disposable PostgreSQL database. */
public final class OAuthPersistenceChecks {
    @FunctionalInterface public interface Connections { Connection open() throws SQLException; }

    private static final String URI = "https://pwa.invalid/callback";
    private static final String VERIFIER = "unit-test-verifier-with-at-least-forty-three-ascii-bytes";
    private final OAuthStore store = new OAuthStore(new PublicClientRegistry(
            Map.of("app", Set.of(URI, URI + "2"), "other", Set.of(URI))));
    private final Connections runtime;
    private final Connection admin;
    private final UUID user = UUID.randomUUID();
    private final UUID org = UUID.randomUUID();
    private final PasswordAccounts.Result password = new PasswordAccounts.Result(PasswordAccounts.Status.VERIFIED, user);

    public OAuthPersistenceChecks(Connections runtime, Connection admin) {
        this.runtime = runtime;
        this.admin = admin;
    }

    public void verify() throws Exception {
        sql(admin, "INSERT INTO tt.organization(id,name,status) VALUES (?,'OAuth test','ACTIVE')", org);
        sql(admin, "INSERT INTO tt.app_user(id,organization_id,email,status) VALUES (?,?,?,'ACTIVE')",
                user, org, user + "@example.invalid");
        try (var db = runtime.open()) {
            assertTrue(db.getAutoCommit());
            assertThrows(SQLException.class, () -> store.begin(db, authorization()));
            db.setAutoCommit(false);
            privileges(db);
            quotaAndPurge(db);
            concurrentQuota();
            stateBoundaries(db);
            transitions(db);
            exchangeAndRollback(db);
            mfa(db);
            contention(db, false);
            contention(db, true);
        } finally {
            // Remove only this fixture's committed rows, including anonymous interactions.
            sql(admin, "DELETE FROM tt.oauth_interaction WHERE state=?", user.toString());
            sql(admin, "DELETE FROM tt.app_user WHERE id=?", user);
            // Historical privilege-grant audit retains the synthetic organization in this disposable DB.
        }
    }

    private void concurrentQuota() throws Exception {
        String client = "concurrent-" + UUID.randomUUID();
        String begin = "SELECT tt.oauth_begin(?,?,?,?,?,?,?)";
        sql(admin,"INSERT INTO tt.interaction_budget VALUES(?,clock_timestamp(),119)","client:"+client);
        try (var pool = Executors.newFixedThreadPool(2)) {
            var ready = new java.util.concurrent.CyclicBarrier(2);
            java.util.concurrent.Callable<String> task = () -> {
                try (var c = runtime.open()) {
                    c.setAutoCommit(false);
                    sql(c,"SET LOCAL statement_timeout='8s'");
                    ready.await(5,TimeUnit.SECONDS);
                    try {
                        sql(c,begin,UUID.randomUUID(),new byte[32],client,URI,Pkce.challenge(VERIFIER),user.toString(),null);
                        c.commit();
                        return "accepted";
                    } catch (SQLException failure) { c.rollback(); return failure.getSQLState(); }
                }
            };
            var left = pool.submit(task);
            var right = pool.submit(task);
            assertEquals(Set.of("accepted","TT429"),Set.of(left.get(12,TimeUnit.SECONDS),right.get(12,TimeUnit.SECONDS)));
        } finally { sql(admin,"DELETE FROM tt.interaction_budget WHERE client_id=?","client:"+client); }
    }

    private void quotaAndPurge(Connection db) throws SQLException {
        // The disposable fixture owns this transaction; every mutation below is rolled back.
        String client = "quota-" + UUID.randomUUID();
        UUID id = UUID.randomUUID();
        try {
            admin.setAutoCommit(false);
            sql(admin,"INSERT INTO tt.interaction_budget VALUES(?,clock_timestamp(),119)","client:"+client);
            String begin = "SELECT tt.oauth_begin(?,?,?,?,?,?,?)";
            sql(admin,begin,id,new byte[32],client,URI,Pkce.challenge(VERIFIER),"test",null);
            sql(admin,"SAVEPOINT quota");
            assertEquals("TT429",assertThrows(SQLException.class,()->sql(admin,begin,UUID.randomUUID(),
                    new byte[32],client,URI,Pkce.challenge(VERIFIER),"test",null)).getSQLState());
            sql(admin,"ROLLBACK TO quota");
            sql(admin,"UPDATE tt.oauth_interaction SET created_at=created_at-interval '2 days',"
                    +"expires_at=expires_at-interval '2 days' WHERE id=?",id);
            sql(admin,"INSERT INTO tt.oauth_code(interaction_id,code_hash,issued_at,expires_at,consumed_at,token_id,token_expiry) "
                    +"SELECT ?,sha256(uuid_send(gen_random_uuid())),t,t+interval '60s',t,gen_random_uuid(),clock_timestamp() "
                    +"FROM (SELECT clock_timestamp()-interval '2 days' t) s",id);
            sql(admin,"SELECT tt.purge_interactions()");
            assertEquals("1",scalar(admin,"SELECT count(*) FROM tt.oauth_code WHERE interaction_id=?",id));
            sql(admin,"UPDATE tt.oauth_code SET token_expiry=consumed_at+interval '15 minutes' WHERE interaction_id=?",id);
            sql(admin,"SELECT tt.purge_interactions()");
            assertEquals("0",scalar(admin,"SELECT count(*) FROM tt.oauth_interaction WHERE id=?",id));
        } finally { admin.rollback(); admin.setAutoCommit(true); }
        assertEquals("false",scalar(db,"SELECT has_function_privilege(current_user,'tt.purge_interactions()','EXECUTE')::text"));
        db.rollback();
    }

    private Map<String,List<String>> authorization() {
        return Map.of("client_id", List.of("app"), "redirect_uri", List.of(URI), "scope", List.of("profile"),
                "response_type", List.of("code"), "code_challenge_method", List.of("S256"),
                "code_challenge", List.of(Pkce.challenge(VERIFIER)), "state", List.of(user.toString()));
    }

    private Map<String,List<String>> exchange(OAuthSecret code) {
        return new HashMap<>(Map.of("grant_type", List.of("authorization_code"), "client_id", List.of("app"),
                "redirect_uri", List.of(URI), "code", List.of(code.value()), "code_verifier", List.of(VERIFIER)));
    }

    private void stateBoundaries(Connection db) throws SQLException {
        var p = new HashMap<>(authorization());
        String printable = java.util.stream.IntStream.rangeClosed(32,126)
                .collect(StringBuilder::new,StringBuilder::appendCodePoint,StringBuilder::append).toString();
        for (String state : List.of(" ",printable,"~".repeat(512))) {
            p.put("state",List.of(state));
            assertEquals(state,store.view(db,store.begin(db,p)).state());
        }
        db.rollback();
        for (String state : List.of("", "x".repeat(513), "\r","\n","\u007f","é")) {
            p.put("state",List.of(state));
            assertEquals(OAuthError.INVALID_REQUEST,
                    assertThrows(OAuthError.Failure.class, () -> store.begin(db,p)).error());
            var violation = assertThrows(SQLException.class, () -> sql(db,
                    "SELECT tt.oauth_begin(?,?,?,?,?,?,?)",UUID.randomUUID(),new byte[32],"app",URI,
                    Pkce.challenge(VERIFIER),state,"profile"));
            assertEquals("23514",violation.getSQLState());
            db.rollback();
        }
    }

    private void privileges(Connection db) throws SQLException {
        try (var q = db.createStatement(); var rows = q.executeQuery("""
                SELECT p.proname, p.prosecdef, has_function_privilege(current_user,p.oid,'EXECUTE'),
                       EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
                              WHERE a.grantee=0 AND a.privilege_type='EXECUTE'),
                       p.proconfig @> ARRAY['search_path=pg_catalog, pg_temp'] OR
                       p.proconfig @> ARRAY['search_path=pg_catalog,pg_temp'],
                       pg_get_userbyid(p.proowner), has_function_privilege('tt_audit_reader',p.oid,'EXECUTE'),
                       EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
                              WHERE a.privilege_type='EXECUTE' AND a.grantee NOT IN (p.proowner,'tt_app'::regrole))
                FROM pg_proc p JOIN pg_namespace n ON p.pronamespace=n.oid
                WHERE n.nspname='tt' AND left(p.proname,6)='oauth_'
                """)) {
            var seen = new java.util.HashSet<String>();
            while (rows.next()) {
                var name = rows.getString(1);
                assertTrue(seen.add(name), name);
                boolean runtime = !name.equals("oauth_member");
                assertEquals(runtime, rows.getBoolean(2), name);
                assertEquals(runtime, rows.getBoolean(3), name);
                assertFalse(rows.getBoolean(4), name);
                assertTrue(rows.getBoolean(5), name);
                assertEquals("tt_migrator",rows.getString(6),name);
                assertFalse(rows.getBoolean(7),name);
                assertFalse(rows.getBoolean(8),name);
            }
            assertEquals(Set.of("oauth_begin","oauth_view","oauth_member","oauth_authenticate","oauth_deny",
                    "oauth_issue","oauth_exchange","oauth_attach","oauth_revoke_replay","oauth_audit_interaction"),seen);
        }
    }

    // Only this disposable fixture constructs synthetic evidence. The HTTPS scenario exercises real IAM.
    private void authenticate(Connection db, OAuthStore.Interaction handle, PasswordAccounts.Result result,
                              UUID organization, TotpFactor.Proof proof) throws SQLException {
        try {
            var constructor = tn.supcom.tupletrace.security.VerifiedAccount.class.getDeclaredConstructor(
                    PasswordAccounts.Result.class, UUID.class, TotpFactor.Proof.class);
            constructor.setAccessible(true);
            store.authenticate(db,handle,constructor.newInstance(result,organization,proof));
        } catch (ReflectiveOperationException failure) {
            throw new AssertionError("Invalid synthetic IAM fixture",failure);
        }
    }

    private void transitions(Connection db) throws SQLException {
        var pending = store.begin(db, authorization());
        assertEquals(new OAuthStore.View("app", URI, user.toString(), "profile", "PENDING"), store.view(db, pending));
        var wrong = new OAuthStore.Interaction(pending.id(), OAuthSecret.generate());
        assertThrows(OAuthError.Failure.class, () -> store.view(db, wrong));
        assertThrows(OAuthError.Failure.class, () -> authenticate(db, wrong, password, org, null));
        assertThrows(OAuthError.Failure.class, () -> store.approve(db, pending));
        store.deny(db, pending);
        assertEquals("DENIED", store.view(db, pending).phase());
        assertThrows(OAuthError.Failure.class, () -> authenticate(db, pending, password, org, null));
        var noScope = new HashMap<>(authorization());
        noScope.remove("scope");
        var unscoped = store.begin(db, noScope);
        assertNull(store.view(db, unscoped).scope());
        authenticate(db, unscoped, password, org, null);
        assertNull(store.consume(db, exchange(store.approve(db, unscoped))).scope());

        var expired = store.begin(db, authorization());
        db.commit();
        sql(admin, "UPDATE tt.oauth_interaction SET created_at=created_at-interval '5 min',"
                + "expires_at=expires_at-interval '5 min' WHERE id=?", expired.id());
        assertThrows(OAuthError.Failure.class, () -> authenticate(db, expired, password, org, null));
        assertThrows(OAuthError.Failure.class, () -> store.deny(db, expired));
        db.rollback();
        for (var table : List.of("oauth_code","oauth_interaction")) {
            assertEquals("false", scalar(db, """
                    SELECT EXISTS(SELECT FROM pg_class t CROSS JOIN LATERAL
                      aclexplode(coalesce(t.relacl,acldefault('r',t.relowner))) acl
                      WHERE t.oid=to_regclass(?) AND acl.grantee=0)::text
                    """, "tt." + table));
            var name = "tt." + table;
            for (var operation : List.of("SELECT * FROM " + name, "DELETE FROM " + name, "TRUNCATE " + name,
                    "INSERT INTO " + name + " DEFAULT VALUES", "UPDATE " + name + " SET id=id")) {
                var denied = assertThrows(SQLException.class, () -> sql(db, operation));
                assertEquals("42501", denied.getSQLState());
                db.rollback();
            }
        }
    }

    private OAuthSecret issue(Connection db, TotpFactor.Proof proof) throws SQLException {
        var handle = store.begin(db, authorization());
        authenticate(db, handle, password, org, proof);
        assertEquals("AUTHENTICATED", store.view(db, handle).phase());
        assertThrows(OAuthError.Failure.class, () -> store.approve(db,
                new OAuthStore.Interaction(handle.id(), OAuthSecret.generate())));
        var code = store.approve(db, handle);
        assertEquals("ISSUED", store.view(db, handle).phase());
        assertThrows(OAuthError.Failure.class, () -> store.approve(db, handle));
        db.commit();
        assertEquals("1", scalar(admin, "SELECT count(*) FROM tt.oauth_code WHERE interaction_id=? AND code_hash=?",
                handle.id(), code.digest()));
        assertEquals("0", scalar(admin, "SELECT count(*) FROM tt.oauth_code c JOIN tt.oauth_interaction i "
                + "ON i.id=c.interaction_id WHERE i.id=? AND strpos(to_jsonb(c)::text || to_jsonb(i)::text,?)>0",
                handle.id(), code.value()));
        return code;
    }

    private void exchangeAndRollback(Connection db) throws SQLException {
        var code = issue(db, null);
        assertThrows(OAuthError.Failure.class, () -> store.consume(db, exchange(OAuthSecret.generate())));
        for (var mismatch : Map.of("client_id","other","redirect_uri",URI+"2","code_verifier","a".repeat(43)).entrySet()) {
            var bad = exchange(code);
            bad.put(mismatch.getKey(), List.of(mismatch.getValue()));
            var refused = assertThrows(OAuthError.Failure.class, () -> store.consume(db, bad));
            assertEquals(OAuthError.INVALID_GRANT, refused.error());
        }
        db.rollback();
        for (var table : List.of("app_user","organization")) {
            var id = table.equals("app_user") ? user : org;
            sql(admin, "UPDATE tt." + table + " SET status='SUSPENDED' WHERE id=?", id);
            assertThrows(OAuthError.Failure.class, () -> store.consume(db, exchange(code)));
            db.rollback();
            sql(admin, "UPDATE tt." + table + " SET status='ACTIVE' WHERE id=?", id);
        }
        var grant = store.consume(db, exchange(code));
        assertEquals(user, grant.subject());
        assertEquals(org, grant.organization());
        assertEquals("profile", grant.scope());
        assertNotNull(grant.authenticatedAt());
        assertNull(grant.proof());
        db.rollback();
        assertEquals(grant, store.consume(db, exchange(code)));
        db.commit();
        var replay = assertThrows(OAuthStore.ReusedCode.class, () -> store.consume(db, exchange(code)));
        assertEquals(grant.codeId(), replay.codeId());
        db.rollback();
        assertEquals("23505", assertThrows(SQLException.class, () -> sql(admin, "INSERT INTO tt.oauth_code "
                + "(interaction_id,code_hash,issued_at,expires_at) SELECT interaction_id,code_hash,issued_at,expires_at "
                + "FROM tt.oauth_code WHERE id=?", grant.codeId())).getSQLState());
    }

    private void mfa(Connection db) throws SQLException {
        var factor = UUID.randomUUID();
        sql(admin, "INSERT INTO tt.totp_factor(user_id,factor_id,ciphertext,last_step) VALUES (?,?,?,1)",
                user, factor, new byte[48]);
        var interaction = store.begin(db, authorization());
        assertThrows(OAuthError.Failure.class, () -> authenticate(db, interaction, password, org, null));
        var proof = new TotpFactor.Proof(factor, java.time.Instant.parse(
                scalar(db, "SELECT to_char(clock_timestamp() AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"')")));
        authenticate(db, interaction, password, org, proof);
        var code = store.approve(db, interaction);
        db.commit();
        assertEquals(proof, store.consume(db, exchange(code)).proof());
        db.rollback();
        sql(admin, "DELETE FROM tt.totp_factor WHERE user_id=?", user);
        assertThrows(OAuthError.Failure.class, () -> store.consume(db, exchange(code)));
        db.rollback();

        sql(admin, "INSERT INTO tt.role_assignment(organization_id,user_id,role_name) VALUES (?,?,'AUDITEUR')",
                org, user);
        try {
            assertTrue(Integer.parseInt(scalar(db,"SELECT count(*) FROM tt.audit_page(?,?,0,100)",user,org)) > 0);
            assertEquals("0",scalar(db,"SELECT count(*) FROM tt.audit_page(?,?,0,100)",user,UUID.randomUUID()));
            var privileged = store.begin(db, authorization());
            assertThrows(OAuthError.Failure.class, () -> authenticate(db, privileged, password, org, null));
            db.rollback();
        } finally {
            sql(admin, "DELETE FROM tt.role_assignment WHERE user_id=?", user);
            assertEquals("0",scalar(db,"SELECT count(*) FROM tt.audit_page(?,?,0,100)",user,org));
            db.rollback();
        }
    }

    private void contention(Connection holder, boolean expire) throws Exception {
        var code = issue(holder, null);
        int blocker = Integer.parseInt(scalar(holder, "SELECT pg_backend_pid()"));
        if (expire) {
            // Keep the original deadline and hold the row across it.
            sql(admin, "SET statement_timeout='75s'");
            admin.setAutoCommit(false);
            scalar(admin, "SELECT id FROM tt.oauth_code WHERE code_hash=? FOR UPDATE", code.digest());
            blocker = Integer.parseInt(scalar(admin, "SELECT pg_backend_pid()"));
        } else {
            store.consume(holder, exchange(code));
        }
        var executor = Executors.newSingleThreadExecutor();
        try (var waiting = runtime.open()) {
            waiting.setAutoCommit(false);
            sql(waiting, "SET LOCAL statement_timeout='85s'");
            int pid = Integer.parseInt(scalar(waiting, "SELECT pg_backend_pid()"));
            var result = executor.submit(() -> {
                try {
                    store.consume(waiting, exchange(code));
                    waiting.commit();
                    return "unexpected success";
                } catch (OAuthStore.ReusedCode replay) {
                    waiting.rollback();
                    return "reused";
                } catch (OAuthError.Failure failure) {
                    waiting.rollback();
                    return failure.getMessage();
                }
            });
            try {
                long limit = System.nanoTime() + Duration.ofSeconds(5).toNanos();
                while (!"true".equals(scalar(holder, "SELECT (? = ANY(pg_blocking_pids(?)))::text", blocker, pid))) {
                    if (System.nanoTime() >= limit) fail("PostgreSQL did not report the expected lock wait");
                    Thread.sleep(10);
                }
                if (expire) {
                    // Keep the row unchanged: cross the ORIGINAL deadline under lock, verified by the DB clock.
                    assertEquals("true", scalar(admin, "SELECT (clock_timestamp() < expires_at)::text "
                            + "FROM tt.oauth_code WHERE code_hash=?", code.digest()));
                    scalar(admin, "SELECT pg_sleep(greatest(0,extract(epoch FROM expires_at-clock_timestamp()))"
                            + "::double precision + 0.01) FROM tt.oauth_code WHERE code_hash=?", code.digest());
                    admin.commit();
                } else {
                    holder.commit();
                }
                assertEquals(expire ? "invalid_grant" : "reused", result.get(12, TimeUnit.SECONDS));
                if (expire) assertEquals("0", scalar(admin, "SELECT count(*) FROM tt.oauth_code "
                        + "WHERE code_hash=? AND consumed_at IS NOT NULL", code.digest()));
            } finally {
                holder.rollback();
                if (!admin.getAutoCommit()) admin.rollback();
            }
        } finally {
            executor.shutdownNow();
            if (!admin.getAutoCommit()) admin.setAutoCommit(true);
        }
    }

    private static String scalar(Connection db, String sql, Object... args) throws SQLException {
        try (var q = db.prepareStatement(sql)) {
            for (int i=0; i<args.length; i++) q.setObject(i+1, args[i]);
            try (var rows = q.executeQuery()) {
                assertTrue(rows.next());
                return rows.getString(1);
            }
        }
    }
    private static void sql(Connection db, String sql, Object... args) throws SQLException {
        try (var q = db.prepareStatement(sql)) {
            for (int i=0; i<args.length; i++) q.setObject(i+1, args[i]);
            q.execute();
        }
    }
}
