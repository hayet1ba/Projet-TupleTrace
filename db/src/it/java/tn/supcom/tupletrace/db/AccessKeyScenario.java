package tn.supcom.tupletrace.db;

import org.postgresql.ds.PGSimpleDataSource;
import tn.supcom.tupletrace.security.AccessTokens;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Clock;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Set;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

final class AccessKeyScenario {
    private final PGSimpleDataSource runtime = new PGSimpleDataSource();
    private final String password = UUID.randomUUID().toString();
    private final Path directory;
    private final URI uri;

    private AccessKeyScenario(String url, String appPassword, Path directory) {
        this.directory = directory;
        uri = URI.create(url.substring("jdbc:".length()));
        runtime.setUrl(url);
        runtime.setUser("tt_app");
        runtime.setPassword(appPassword);
    }

    private Process operator(String... arguments) throws Exception {
        String python = System.getProperty("os.name").startsWith("Windows") ? "python" : "python3";
        var command = new ArrayList<>(List.of(python, "../ops/keys/manage.py"));
        command.addAll(List.of(arguments));
        var process = new ProcessBuilder(command).redirectErrorStream(true);
        var env = process.environment();
        env.put("TT_KEY_DIR", directory.toString());
        env.put("TT_KEYSTORE_PASSWORD", password);
        env.put("PGHOST", uri.getHost());
        env.put("PGPORT", Integer.toString(uri.getPort() < 0 ? 5432 : uri.getPort()));
        env.put("PGDATABASE", "tupletrace_test");
        return process.start();
    }

    private AccessTokens service() {
        return new AccessTokens(runtime, directory, password::toCharArray, "test-issuer", "test-api", Clock.systemUTC());
    }

    static void check(String url, String appPassword, Path store, Connection admin) throws Exception {
        var test = new AccessKeyScenario(url, appPassword, store);
        try (var sql = admin.createStatement()) {
            try {
                test.exercise(admin);
            } finally {
                // La suite entière exige une base tupletrace_test initialement vide.
                sql.executeUpdate("DELETE FROM tt.signing_key_version WHERE purpose='ACCESS_TOKEN'");
            }
        }
    }

    private void exercise(Connection admin) throws Exception {
        var service = service();
        UUID subject = UUID.randomUUID();
        UUID org = UUID.randomUUID();
        change(admin, "INSERT INTO tt.organization(id,name,status) VALUES (?,'Key test','ACTIVE')", org);
        change(admin, "INSERT INTO tt.app_user(id,organization_id,email,status) VALUES (?,?,?,'ACTIVE')",
                subject, org, subject + "@example.invalid");
        assertEquals(0, operator("rotate").waitFor());
        String original = service.issue(subject);
        assertEquals(subject, service().verify(original).subject());
        String unknownSubject = service.issue(UUID.randomUUID(),org);
        assertThrows(IllegalArgumentException.class, () -> service.verify(unknownSubject));
        var wrongPassword = new AccessTokens(runtime, directory, () -> UUID.randomUUID().toString().toCharArray(),
                "test-issuer", "test-api", Clock.systemUTC());
        assertThrows(java.io.IOException.class, () -> wrongPassword.verify(original));
        var missing = new AccessTokens(runtime, directory.resolve("absent"), password::toCharArray,
                "test-issuer", "test-api", Clock.systemUTC());
        assertThrows(java.io.IOException.class, () -> missing.verify(original));
        sessions(admin, service, subject, org);
        var first = service.jwks().get("keys").getFirst();
        assertEquals(Set.of("kid","kty","crv","x"), first.keySet());
        assertEquals("OKP", first.get("kty"));
        assertEquals("Ed25519", first.get("crv"));
        assertEquals(32, Base64.getUrlDecoder().decode(first.get("x")).length);
        String firstId = first.get("kid");
        String unknown = Base64.getUrlEncoder().withoutPadding().encodeToString(
                ("{\"kid\":\"" + UUID.randomUUID() + "\"}").getBytes(StandardCharsets.UTF_8));
        assertThrows(IllegalArgumentException.class,
                () -> service.verify(original.substring(0, original.lastIndexOf('.') + 1) + unknown));

        var a = operator("rotate", "--expected", firstId);
        var b = operator("rotate", "--expected", firstId);
        assertEquals(1, List.of(a.waitFor(), b.waitFor()).stream().filter(code -> code == 0).count());
        var visible = service.jwks().get("keys");
        assertEquals(2, visible.size());
        String newId = visible.getLast().get("kid");
        assertNotEquals(firstId, newId);
        assertEquals(subject, service.verify(original).subject());
        rejectMismatchedCertificate(service, subject, firstId, newId);
        String current = service.issue(subject);
        assertEquals(subject, service().verify(current).subject());

        try (var expire = admin.prepareStatement("""
                UPDATE tt.signing_key_version SET verify_until=clock_timestamp()-interval '1 second'
                WHERE key_id=? AND status='VERIFY_ONLY'
                """)) {
            expire.setObject(1, UUID.fromString(firstId));
            assertEquals(1, expire.executeUpdate());
        }
        assertThrows(IllegalArgumentException.class, () -> service.verify(original));
        assertEquals(1, service.jwks().get("keys").size());
        var admitted = service.verify(current);
        assertEquals(UUID.fromString(newId), admitted.signingKeyId());
        try (var app = runtime.getConnection()) {
            assertTrue(AccessTokens.isCurrent(app, admitted));
            assertFalse(AccessTokens.isCurrent(app, new AccessTokens.Identity(subject, admitted.tokenId(),
                    admitted.expiresAt(), null, null)));
            assertEquals(0, operator("revoke", newId).waitFor());
            assertFalse(AccessTokens.isCurrent(app, admitted));
        }
        assertThrows(IllegalArgumentException.class, () -> service.verify(current));
        assertTrue(service.jwks().get("keys").isEmpty());
        assertThrows(IllegalStateException.class, () -> service.issue(subject));
    }

    private void rejectMismatchedCertificate(AccessTokens service, UUID subject, String oldId, String activeId)
            throws Exception {
        String alias = "paseto-" + activeId;
        var file = directory.resolve(alias + ".p12");
        byte[] original = java.nio.file.Files.readAllBytes(file);
        char[] secret = password.toCharArray();
        try {
            var active = java.security.KeyStore.getInstance(file.toFile(), secret);
            var prior = java.security.KeyStore.getInstance(directory.resolve("paseto-" + oldId + ".p12").toFile(), secret);
            active.setKeyEntry(alias, active.getKey(alias, secret), secret,
                    new java.security.cert.Certificate[]{prior.getCertificate("paseto-" + oldId)});
            try (var output = java.nio.file.Files.newOutputStream(file)) {
                active.store(output, secret);
            }
            assertThrows(java.security.GeneralSecurityException.class, () -> service.issue(subject));
        } finally {
            java.util.Arrays.fill(secret, (char) 0);
            java.nio.file.Files.write(file, original);
        }
    }

    private static void change(Connection db, String sql, Object... args) throws SQLException {
        try (var q = db.prepareStatement(sql)) {
            for (int i=0; i<args.length; i++) q.setObject(i+1,args[i]);
            assertEquals(1, q.executeUpdate());
        }
    }

    private void sessions(Connection admin, AccessTokens service, UUID user, UUID org) throws Exception {
        UUID code = OAuthSessionFixture.consumed(admin,user,org,"profile",null);
        UUID second = OAuthSessionFixture.consumed(admin,user,org,null,null);
        try (var app = runtime.getConnection()) {
            assertThrows(SQLException.class, () -> service.issueOAuth(app,code,user,org,null,"profile"));
            app.setAutoCommit(false);
            assertThrows(IllegalArgumentException.class, () -> service.issueOAuth(app,code,user,org,null,"audit:read"));
            app.rollback();
            var first = service.issueOAuth(app,code,user,org,null,"profile");
            assertFalse(first.toString().contains(first.value()));
            assertThrows(IllegalArgumentException.class, () -> service.verify(first.value()));
            var other = service.issueOAuth(app,second,user,org,null,null);
            app.commit();
            var admitted = service.verify(first.value());
            assertEquals(user, admitted.subject());
            assertEquals("",service.verify(other.value()).oauthScope());

            admin.setAutoCommit(false);
            try {
                try (var revoke = admin.prepareStatement("SELECT tt.revoke_access_key(?)")) {
                    revoke.setObject(1, admitted.signingKeyId());
                    revoke.execute();
                    assertFalse(AccessTokens.isCurrent(admin, admitted));
                    assertTrue(AccessTokens.isCurrent(app, admitted));
                    admin.rollback();
                    assertTrue(AccessTokens.isCurrent(admin, admitted));
                }
                for (String mutation : List.of("token_expiry=now()-interval '1 second'",
                        "token_expiry=token_expiry+interval '1 second'", "token_id=gen_random_uuid()")) {
                    change(admin,"UPDATE tt.oauth_code SET " + mutation + " WHERE id=?",code);
                    assertThrows(IllegalArgumentException.class, () -> service.verify(admin,first.value()));
                    admin.rollback();
                }
                for (String mutation : List.of("scope='audit:read'", "used_recovery=true", "phase='DENIED'")) {
                    change(admin,"UPDATE tt.oauth_interaction SET " + mutation
                            + " WHERE id=(SELECT interaction_id FROM tt.oauth_code WHERE id=?)",code);
                    assertThrows(IllegalArgumentException.class, () -> service.verify(admin,first.value()));
                    admin.rollback();
                }
                for (String mutation : List.of("status='CLOSED'", "status='SUSPENDED'", "sessions_revoked_at=now()")) {
                    change(admin,"UPDATE tt.app_user SET " + mutation + " WHERE id=?",user);
                    assertThrows(IllegalArgumentException.class, () -> service.verify(admin,first.value()));
                    admin.rollback();
                }
                change(admin,"UPDATE tt.organization SET status='SUSPENDED' WHERE id=?",org);
                assertThrows(IllegalArgumentException.class, () -> service.verify(admin,first.value()));
                admin.rollback();
                // A concurrent reader sees the previous state until logout commits, then must refuse.
                try (var logout = app.prepareStatement("SELECT tt.logout_token(?,?)")) {
                    logout.setObject(1,first.identity().tokenId());
                    logout.setTimestamp(2,Timestamp.from(first.identity().expiresAt()));
                    logout.execute();
                }
                assertEquals(user,service.verify(first.value()).subject());
                app.commit();
                assertThrows(IllegalArgumentException.class, () -> service.verify(first.value()));
                assertEquals(user,service.verify(other.value()).subject());
                change(admin,"DELETE FROM tt.oauth_code WHERE id=?",second);
                admin.commit();
                assertThrows(IllegalArgumentException.class, () -> service.verify(other.value()));
            } finally {
                admin.rollback();
                admin.setAutoCommit(true);
            }
        }
    }
}
