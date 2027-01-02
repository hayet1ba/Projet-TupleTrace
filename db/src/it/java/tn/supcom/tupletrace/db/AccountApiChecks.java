package tn.supcom.tupletrace.db;

import jakarta.json.Json;
import org.postgresql.ds.PGSimpleDataSource;
import tn.supcom.tupletrace.security.AccessTokens;
import tn.supcom.tupletrace.security.TotpFactor;
import tn.supcom.tupletrace.security.PasswordAccounts;

import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import java.io.StringReader;
import java.net.URI;
import java.net.http.*;
import java.nio.file.Path;
import java.security.KeyStore;
import java.sql.*;
import java.time.*;
import java.util.*;

import static org.junit.jupiter.api.Assertions.*;

/** Vérifications HTTPS après déploiement sur le serveur et la base jetables du job build. */
public final class AccountApiChecks {
    private static final String CORRELATION = "X-Correlation-ID";
    private static final String CLIENT_CORRELATION = "11111111-1111-4111-8111-111111111111";
    private final Connection operator;
    private final HttpClient client;
    private final UUID user = UUID.randomUUID(), org = UUID.randomUUID(), other = UUID.randomUUID();
    private final String email = user + "@example.invalid";
    private final String password = "TupleTrace-fixture-\u00e9-\ud83d\udd12";
    // Raw credential generated with bcprov-jdk18on 1.87, frozen in PasswordHasherTest.
    private static final String HISTORICAL_SALT = "101112131415161718191a1b1c1d1e1f";
    private static final String HISTORICAL_VERIFIER = "79d3c37210e0b7cee2cd4f4e9f86c1eebe76a7aac3b07547578cd588fa4667b5";

    private AccountApiChecks(Connection operator, HttpClient client) {
        this.operator = operator;
        this.client = client;
    }

    public static void main(String[] args) throws Exception {
        boolean timingOnly = args.length == 2 && "--timing".equals(args[1]);
        boolean catalogOnly = args.length >= 2 && "--jwks".equals(args[1]);
        if (args.length != 1 && !timingOnly && !catalogOnly) throw new IllegalArgumentException("Expected trust store and optional --timing or --jwks");
        var trust = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        trust.init(KeyStore.getInstance(Path.of(args[0]).toFile(), (char[]) null));
        var tls = SSLContext.getInstance("TLS");
        tls.init(null, trust.getTrustManagers(), null);
        var client = HttpClient.newBuilder().sslContext(tls).connectTimeout(Duration.ofSeconds(5)).build();
        try (var db = DriverManager.getConnection(System.getenv("TT_JDBC_URL"), "tt_migrator",
                System.getenv("TT_MIGRATION_PASSWORD")); var check = db.createStatement();
             var row = check.executeQuery("SELECT current_database()")) {
            assertTrue(row.next());
            assertEquals("tupletrace_test", row.getString(1));
            if (timingOnly) {
                new LoginTimingChecks(db, client).run();
                return;
            }
            var checks = new AccountApiChecks(db, client);
            var published = checks.verifyPublicCatalog();
            if (catalogOnly) {
                assertEquals(Arrays.asList(args).subList(2, args.length), published, "Published key versions in order");
                return;
            }
            assertFalse(published.isEmpty(), "Qualification requires an active signing key");
            checks.run();
        }
        System.out.println("Contrôles HTTPS des comptes, des rôles, des organisations et des jetons réussis.");
    }

    private List<String> verifyPublicCatalog() throws Exception {
        var reference = tokens(Clock.systemUTC());
        var keys = reference.jwks().get("keys");
        var expected = Json.createArrayBuilder();
        for (var key : keys) {
            assertEquals(Set.of("kid", "kty", "crv", "x"), key.keySet());
            expected.add(Json.createObjectBuilder(key));
        }

        var response = request("/.well-known/jwks.json", null, null, 200);
        assertTrue(response.headers().allValues("Cache-Control").contains("no-store"));
        try (var reader = Json.createReader(new StringReader(response.body()))) {
            assertEquals(Json.createObjectBuilder().add("keys", expected).build(), reader.readObject());
        }
        return keys.stream().map(key -> key.get("kid")).toList();
    }

    private void update(String sql, Object... values) throws SQLException {
        try (var stmt = operator.prepareStatement(sql)) {
            for (int i = 0; i < values.length; i++) stmt.setObject(i + 1, values[i]);
            stmt.executeUpdate();
        }
    }

    private void setOrganizationReadPermission(boolean enabled) throws SQLException {
        try (var stmt = operator.prepareStatement(
                "SELECT tt.rbac_set_permission('ENQUETEUR','organizations:read',?,?)")) {
            stmt.setBoolean(1, enabled);
            stmt.setObject(2, UUID.randomUUID());
            try (var rows = stmt.executeQuery()) {
                assertTrue(rows.next(), "Policy function must return one row");
                assertFalse(rows.next(), "Policy function must return exactly one row");
            }
        }
        try (var stmt = operator.prepareStatement("""
                SELECT enabled FROM tt.rbac_role_permission
                WHERE role_name='ENQUETEUR' AND permission='organizations:read'
                """); var rows = stmt.executeQuery()) {
            assertTrue(rows.next(), "Policy binding must exist");
            assertEquals(enabled, rows.getBoolean(1));
            assertFalse(rows.next(), "Policy binding must be unique");
        }
    }

    private HttpResponse<String> request(String path, String json, String bearer, int expected) throws Exception {
        var req = HttpRequest.newBuilder(URI.create("https://localhost:8443/api" + path)).timeout(Duration.ofSeconds(10));
        req.header(CORRELATION, CLIENT_CORRELATION);
        if (json != null) req.header("Content-Type", "application/json").POST(HttpRequest.BodyPublishers.ofString(json));
        if (bearer != null) req.header("Authorization", "Bearer " + bearer);
        var result = client.send(req.build(), HttpResponse.BodyHandlers.ofString());
        if (expected != 0) assertEquals(expected, result.statusCode(), path);
        assertEquals("no-store", result.headers().firstValue("Cache-Control").orElse(""), path);
        return result;
    }

    private String login(String name, String supplied, int expected) throws Exception {
        return login(name, supplied, null, expected);
    }

    private HttpResponse<String> credentials(String name, String supplied, String otp, int expected) throws Exception {
        var json = Json.createObjectBuilder().add("email", name).add("password", supplied);
        if (otp != null) json.add("otp", otp);
        return request("/auth/login", json.build().toString(), null, expected);
    }

    private String login(String name, String supplied, String otp, int expected) throws Exception {
        var response = credentials(name, supplied, otp, expected);
        String body = response.body();
        if (expected == 202) {
            try (var reader = Json.createReader(new StringReader(body))) {
                var challenge = reader.readObject();
                assertEquals(Set.of("next"), challenge.keySet());
                assertEquals("totp", challenge.getString("next"));
            }
            return null;
        }
        if (expected != 200) {
            problem(body, expected, response.headers());
            return null;
        }
        return accessToken(body);
    }

    static void problem(String body, int status, java.net.http.HttpHeaders headers) {
        assertTrue(headers.firstValue("Content-Type").orElseThrow().startsWith("application/problem+json"));
        String id = UUID.fromString(headers.firstValue("X-Correlation-ID").orElseThrow()).toString();
        try (var reader = Json.createReader(new StringReader(body))) {
            var p = reader.readObject();
            assertEquals(Set.of("type","title","status","instance","traceId"), p.keySet());
            assertEquals("about:blank", p.getString("type"));
            assertEquals(status, p.getInt("status"));
            assertEquals(Map.of(400,"Bad Request",401,"Unauthorized",403,"Forbidden",404,"Not Found",409,"Conflict",
                    415,"Unsupported Media Type",429,"Too Many Requests",500,"Internal Server Error",503,"Service Unavailable").get(status), p.getString("title"));
            assertEquals("urn:uuid:" + id, p.getString("instance"));
            assertEquals(id, p.getString("traceId"));
        }
    }

    private static String accessToken(String body) {
        try (var reader = Json.createReader(new StringReader(body))) {
            var response = reader.readObject();
            assertEquals("Bearer", response.getString("token_type"));
            return response.getString("access_token");
        }
    }

    private AccessTokens tokens(Clock clock) {
        var ds = new PGSimpleDataSource();
        ds.setUrl(System.getenv("TT_JDBC_URL"));
        ds.setUser("tt_app");
        ds.setPassword(System.getenv("TT_APP_PASSWORD"));
        return new AccessTokens(ds, Path.of(System.getenv("TT_KEY_DIR")),
                () -> System.getenv("TT_KEYSTORE_PASSWORD").toCharArray(),
                System.getenv("TT_TOKEN_ISSUER"), System.getenv("TT_TOKEN_AUDIENCE"), clock);
    }

    private byte[] enroll(UUID account) throws Exception {
        byte[] seed = new byte[20];
        new java.security.SecureRandom().nextBytes(seed);
        TotpFactor.enroll(operator, account, seed);
        return seed;
    }

    private static long step() {
        return Instant.now().getEpochSecond() / 30;
    }

    private String concurrentLogin(String otp) throws Exception {
        try (var pool = java.util.concurrent.Executors.newFixedThreadPool(2)) {
            var start = new java.util.concurrent.CyclicBarrier(2);
            java.util.concurrent.Callable<HttpResponse<String>> attempt = () -> {
                start.await();
                return credentials(email, password, otp, 0);
            };
            var first = pool.submit(attempt);
            var second = pool.submit(attempt);
            var a = first.get();
            var b = second.get();
            assertEquals(List.of(200,401), java.util.stream.Stream.of(a,b)
                    .map(HttpResponse::statusCode).sorted().toList());
            return accessToken((a.statusCode() == 200 ? a : b).body());
        }
    }

    private static UUID correlationId(HttpResponse<String> response) {
        var values = response.headers().allValues(CORRELATION);
        assertEquals(1, values.size(), CORRELATION);
        var value = values.getFirst();
        var id = UUID.fromString(value);
        assertEquals(id.toString(), value);
        assertEquals(4, id.version());
        assertNotEquals(CLIENT_CORRELATION, value);
        return id;
    }

    private void checkEvent(HttpResponse<String> response, String kind, UUID actor, UUID organization, UUID target)
            throws SQLException {
        var correlation = correlationId(response);
        try (var stmt = operator.prepareStatement("""
                SELECT event_type,actor_id,organization_id,target_id FROM tt.audit_event WHERE correlation_id=? AND event_type=?
                """)) {
            stmt.setObject(1, correlation);
            stmt.setString(2, kind);
            try (var row = stmt.executeQuery()) {
                assertTrue(row.next());
                assertEquals(kind, row.getString(1));
                assertEquals(actor, row.getObject(2, UUID.class));
                assertEquals(organization, row.getObject(3, UUID.class));
                assertEquals(target, row.getObject(4, UUID.class));
                assertFalse(row.next());
            }
        }
    }

    private void assertNoSuccess(HttpResponse<String> response, String successEvent) throws SQLException {
        try (var query = operator.prepareStatement("SELECT 1 FROM tt.audit_event WHERE correlation_id=? AND event_type=?")) {
            query.setObject(1, correlationId(response));
            query.setString(2, successEvent);
            try (var rows = query.executeQuery()) {
                assertFalse(rows.next());
            }
        }
    }

    private void checkScope(String token) throws Exception {
        var foreign = request("/organizations/" + other, null, token, 404);
        var missing = request("/organizations/" + UUID.randomUUID(), null, token, 404);
        problem(foreign.body(), 404, foreign.headers());
        problem(missing.body(), 404, missing.headers());
        for (var denial : List.of(foreign, missing)) {
            assertEquals("no-store", denial.headers().firstValue("Cache-Control").orElseThrow());
            assertTrue(denial.headers().firstValue("WWW-Authenticate").isEmpty());
            checkOrganizationDecision(denial, "IAM_ORGANIZATION_NOT_FOUND");
        }
    }

    private void checkOrganizationDecision(HttpResponse<String> response, String expectedEvent) throws SQLException {
        checkEvent(response, expectedEvent, user, org, null);
        try (var query = operator.prepareStatement("SELECT count(*) FROM tt.audit_event WHERE correlation_id=?")) {
            query.setObject(1, correlationId(response));
            try (var rows = query.executeQuery()) {
                assertTrue(rows.next());
                assertEquals(1, rows.getInt(1), "One audit decision per organization request");
            }
        }
    }

    private static final Map<String, List<String>> DEFAULT_PERMISSIONS = Map.of(
            "PROPRIETAIRE", List.of("datasets:import", "datasets:protect", "datasets:read", "distributions:validate"),
            "GESTIONNAIRE", List.of("distributions:prepare", "recipients:manage"),
            "DESTINATAIRE", List.of("copies:download"),
            "ENQUETEUR", List.of("investigations:run"),
            "ADMINISTRATEUR", List.of("iam:admin"),
            "AUDITEUR", List.of("audit:read", "organizations:read", "private:read"));

    private void assertProfile(HttpResponse<String> response, UUID account, UUID organization, String... roles) {
        var permissions = Arrays.stream(roles).flatMap(role -> DEFAULT_PERMISSIONS.get(role).stream())
                .distinct().sorted().toList();
        assertProfile(response, account, organization, List.of(roles), permissions);
    }

    static void assertProfile(HttpResponse<String> response, UUID account, UUID organization,
                              List<String> roles, List<String> permissions) {
        assertEquals(200, response.statusCode());
        assertEquals("no-store", response.headers().firstValue("Cache-Control").orElseThrow());
        assertTrue(response.headers().firstValue("Content-Type").orElseThrow().startsWith("application/json"));
        try (var reader = Json.createReader(new StringReader(response.body()))) {
            var profile = reader.readObject();
            assertEquals(Set.of("id", "org", "roles", "permissions"), profile.keySet());
            assertEquals(account.toString(), profile.getString("id"));
            assertEquals(organization.toString(), profile.getString("org"));
            var expectedRoles = Json.createArrayBuilder();
            for (String role : roles) expectedRoles.add(role);
            assertEquals(expectedRoles.build(), profile.getJsonArray("roles"));
            var expectedPermissions = Json.createArrayBuilder();
            permissions.forEach(expectedPermissions::add);
            assertEquals(expectedPermissions.build(), profile.getJsonArray("permissions"));
        }
    }

    private void run() throws Exception {
        update("INSERT INTO tt.organization(id,name,status) VALUES (?,'A','ACTIVE'),(?,'B','ACTIVE')", org, other);
        update("INSERT INTO tt.app_user(id,email,organization_id,status) VALUES (?,?,?,'ACTIVE')", user,email,org);
        update("INSERT INTO tt.password_credential(user_id,salt,verifier) VALUES (?,decode(?,'hex'),decode(?,'hex'))",
                user, HISTORICAL_SALT, HISTORICAL_VERIFIER);
        String grant = "INSERT INTO tt.role_assignment(organization_id,user_id,role_name) VALUES (?,?,'AUDITEUR')";
        UUID colleague = UUID.randomUUID();
        String colleagueEmail = colleague + "@example.invalid";
        String colleaguePassword = UUID.randomUUID().toString();
        update("INSERT INTO tt.app_user(id,email,organization_id,status) VALUES (?,?,?,'ACTIVE')",
                colleague, colleagueEmail, other);
        PasswordAccounts.enroll(operator, colleague, colleaguePassword.toCharArray());
        update(grant, other, colleague);
        login(email, UUID.randomUUID().toString(), 401);
        var queryLogin = request("/auth/login?extra=ignored", "{\"email\":\"user@example.invalid\",\"password\":\"x\"}", null, 400);
        problem(queryLogin.body(), 400, queryLogin.headers());
        login("unknown-" + email, password, 401);
        request("/auth/login", "{\"email\":\"x\",\"password\":\"x\",\"roles\":[\"AUDITEUR\"]}", null, 400);
        String token = login(email, password, 200);
        // The standalone db runner already supplies JDBC, JUnit and the security module.
        // Load the API test fixture built by the same reactor without adding a WAR dependency.
        var paths = new java.net.URL[] {
                Path.of("tupletrace-api/target/classes").toUri().toURL(),
                Path.of("tupletrace-api/target/test-classes").toUri().toURL()
        };
        try (var api = new java.net.URLClassLoader(paths, AccountApiChecks.class.getClassLoader())) {
            var checks = api.loadClass("tn.supcom.tupletrace.api.AuditTransactionChecks");
            checks.getMethod("run", Connection.class, AccessTokens.Identity.class)
                    .invoke(null, operator, tokens(Clock.systemUTC()).verify(token));
        }
        var anonymous = request("/auth/me", null, null, 401);
        assertEquals("Bearer realm=\"TupleTrace\"", anonymous.headers().firstValue("WWW-Authenticate").orElseThrow());
        request("/auth/me", null, "invalid", 401);
        var profile = request("/auth/me", null, token, 200);
        assertNotEquals(correlationId(anonymous), correlationId(profile));
        assertProfile(profile, user, org);
        try (var stmt = operator.prepareStatement("""
                SELECT profile,encode(salt,'hex'),encode(verifier,'hex')
                FROM tt.password_credential WHERE user_id=?
                """)) {
            stmt.setObject(1, user);
            try (var row = stmt.executeQuery()) {
                assertTrue(row.next());
                assertEquals("argon2id-v19-m65536-t3-p1", row.getString(1));
                assertEquals(HISTORICAL_SALT, row.getString(2));
                assertEquals(HISTORICAL_VERIFIER, row.getString(3));
            }
        }
        String mine = "/organizations/" + org;
        request(mine, null, null, 401);
        checkEvent(request("/private", null, token, 403), "IAM_AUTHORIZATION_DENIED", user, org, null);
        checkScope(token);
        checkOrganizationDecision(request(mine, null, token, 403), "IAM_AUTHORIZATION_DENIED");

        // A delegated ordinary role can carry the permission without satisfying the route's MFA policy.
        update("INSERT INTO tt.role_assignment(organization_id,user_id,role_name) VALUES (?,?,'ENQUETEUR')", org, user);
        try {
            setOrganizationReadPermission(true);
            checkOrganizationDecision(request(mine, null, token, 403), "IAM_AUTHORIZATION_DENIED");
        } finally {
            setOrganizationReadPermission(false);
            update("DELETE FROM tt.role_assignment WHERE user_id=? AND role_name='ENQUETEUR'", user);
        }
        var invalidOrganizationToken = request(mine, null, "invalid", 401);
        assertEquals("Bearer realm=\"TupleTrace\"", invalidOrganizationToken.headers()
                .firstValue("WWW-Authenticate").orElseThrow());
        request("/auth/factor/revoke", "{}", token, 403);
        update(grant, org, user);
        for (String role : List.of("ADMINISTRATEUR", "PROPRIETAIRE", "AUDITEUR")) {
            update("UPDATE tt.role_assignment SET role_name=? WHERE user_id=?", role, user);
            request(mine, null, token, 401);
            request("/auth/me", null, token, 401);
            login(email, password, 202);
            login(email, password, "000000", 401);
        }
        byte[] seed = enroll(user);
        long counter = step();
        // Pick a historical code distinct from the three currently admissible values.
        long old = counter - 5;
        var current = List.of(TotpFactor.code(seed,counter-1), TotpFactor.code(seed,counter), TotpFactor.code(seed,counter+1));
        while (current.contains(TotpFactor.code(seed,old))) old--;
        login(email, password, TotpFactor.code(seed,old), 401);
        String wrong = "000000";
        while (current.contains(wrong)) wrong = String.format(Locale.ROOT, "%06d", Integer.parseInt(wrong) + 1);
        login(email, password, wrong, 401);
        login(email, password, 202);
        String accepted = TotpFactor.code(seed, step());
        token = concurrentLogin(accepted);
        assertProfile(request("/auth/me", null, token, 200), user, org, "AUDITEUR");
        var signer = tokens(Clock.systemUTC());
        var proof = signer.verify(token).proof();
        String auditToken;
        operator.setAutoCommit(false);
        try {
            UUID code = OAuthSessionFixture.consumed(operator,user,org,"audit:read",proof);
            auditToken = signer.issueOAuth(operator,code,user,org,proof,"audit:read").value();
            operator.commit();
        } finally {
            operator.rollback();
            operator.setAutoCommit(true);
        }
        var page = request("/audit?limit=1",null,auditToken,200);
        try (var reader = Json.createReader(new StringReader(page.body()))) {
            var entries = reader.readArray();
            assertEquals(1,entries.size());
            assertEquals(Set.of("position","traceId","event","occurredAt"),entries.getJsonObject(0).keySet());
        }
        request("/audit?limit=101",null,auditToken,400);
        request("/audit?organization="+other,null,auditToken,400);
        for (String query : List.of("limit=1&limit=2","after=0&after=0","after=-1","limit=0",
                "limit=abc","limit=%2B1","after=-0","limit=%D9%A1","after=9223372036854775808","limit=2147483648")) {
            var invalid = request("/audit?"+query,null,auditToken,400);
            problem(invalid.body(),400,invalid.headers());
        }
        request("/audit",null,token,403);
        login(email, password, accepted, 401);
        request("/private", null, token, 200);
        var deniedScope = request(mine, null, auditToken, 403);
        assertEquals("Bearer error=\"insufficient_scope\"", deniedScope.headers()
                .firstValue("WWW-Authenticate").orElseThrow());
        checkOrganizationDecision(deniedScope, "IAM_AUTHORIZATION_DENIED");
        checkScope(auditToken);
        checkOrganizationDecision(request(mine, null, token, 403), "IAM_AUTHORIZATION_DENIED");
        checkScope(token);
        var colleagueSeed = enroll(colleague);
        String wrongCode = "000000";
        long colleagueStep = step();
        var possible = new HashSet<String>();
        for (long delta = -1; delta <= 2; delta++) possible.add(TotpFactor.code(colleagueSeed, colleagueStep + delta));
        while (possible.contains(wrongCode)) wrongCode = String.format(Locale.ROOT, "%06d", Integer.parseInt(wrongCode) + 1);
        for (int i = 0; i < 5; i++) login(colleagueEmail, colleaguePassword, wrongCode, 401);
        login(colleagueEmail, colleaguePassword, TotpFactor.code(colleagueSeed, step()), 401);
        update("UPDATE tt.totp_factor SET window_start=now()-interval '5 minutes' WHERE user_id=?", colleague);
        String otherToken = login(colleagueEmail, colleaguePassword, TotpFactor.code(colleagueSeed,step()), 200);
        update("INSERT INTO tt.role_assignment(organization_id,user_id,role_name) VALUES (?,?,'DESTINATAIRE')",
                other, colleague);
        assertProfile(request("/auth/me?user=" + user + "&organization=" + org, null, otherToken, 200),
                colleague, other, "AUDITEUR", "DESTINATAIRE");
        assertProfile(request("/auth/me?user=" + colleague + "&organization=" + other, null, token, 200),
                user, org, "AUDITEUR");
        request("/organizations/" + other, null, otherToken, 403);
        request(mine, null, otherToken, 404);
        request("/private", null, null, 401);
        for (String role : List.of("PROPRIETAIRE", "ADMINISTRATEUR", "GESTIONNAIRE", "ENQUETEUR", "DESTINATAIRE")) {
            update("UPDATE tt.role_assignment SET role_name=? WHERE user_id=?", role, user);
            assertProfile(request("/auth/me", null, token, 200), user, org, role);
            request("/private", null, token, 403);
            checkEvent(request(mine, null, token, 403), "IAM_AUTHORIZATION_DENIED", user, org, null);
            checkScope(token);
        }
        update("UPDATE tt.role_assignment SET role_name='AUDITEUR' WHERE user_id=?", user);
        update("INSERT INTO tt.role_assignment(organization_id,user_id,role_name) VALUES (?,?,'ENQUETEUR')", org, user);
        assertProfile(request("/auth/me", null, token, 200), user, org, "AUDITEUR", "ENQUETEUR");
        request(mine, null, token, 403);
        update("DELETE FROM tt.role_assignment WHERE user_id=?", user);
        assertProfile(request("/auth/me", null, token, 200), user, org);
        request(mine, null, token, 403);
        update("UPDATE tt.app_user SET organization_id=? WHERE id=?", other,user);
        request("/auth/me", null, token, 401);
        request("/private", null, token, 401);
        update("UPDATE tt.app_user SET organization_id=? WHERE id=?", org,user);
        update(grant, org, user);
        update("UPDATE tt.app_user SET status='SUSPENDED' WHERE id=?", user);
        request("/auth/me", null, token, 401);
        login(email, password, TotpFactor.code(seed, step() + 1), 401);
        request(mine, null, token, 401);
        update("UPDATE tt.app_user SET status='ACTIVE' WHERE id=?", user);
        update("UPDATE tt.organization SET status='SUSPENDED' WHERE id=?", org);
        request("/auth/me", null, token, 401);
        login(email, password, TotpFactor.code(seed, step() + 1), 401);
        request(mine, null, token, 401);
        update("UPDATE tt.organization SET status='ACTIVE' WHERE id=?", org);
        var identity = tokens(Clock.systemUTC()).verify(token);
        assertEquals(user, identity.subject());
        assertEquals(org, identity.organization());
        String second = login(email, password, TotpFactor.code(seed, step() + 1), 200);
        update("INSERT INTO tt.revoked_access_token(token_id,expires_at) VALUES (?,?)",
                identity.tokenId(), Timestamp.from(identity.expiresAt()));
        request("/auth/me", null, token, 401);
        request("/private", null, token, 401);
        request(mine, null, token, 401);
        request("/private", null, second, 200);
        var past = tokens(Clock.offset(Clock.systemUTC(), Duration.ofMinutes(-16)));
        String expiredToken = past.issue(user, org);
        request("/private", null, expiredToken, 401);
        request(mine, null, expiredToken, 401);
        request("/private", null, tokens(Clock.systemUTC()).issue(user), 401);
        String[] parts = second.split("\\.");
        byte[] signed = Base64.getUrlDecoder().decode(parts[2]);
        signed[signed.length - 1] ^= 1;
        parts[2] = Base64.getUrlEncoder().withoutPadding().encodeToString(signed);
        request("/private", null, String.join(".", parts), 401);
        var stale = new TotpFactor.Proof(identity.proof().factor(), Instant.now().minusSeconds(301));
        var staleToken = tokens(Clock.systemUTC()).issue(user,org,stale);
        request("/private", null, staleToken, 200);
        request("/auth/factor/revoke", "{}", staleToken, 403);
        var service = tokens(Clock.systemUTC());
        var staleIdentity = service.verify(staleToken);
        var foreignIdentity = service.verify(otherToken);
        String foreignSelector = Json.createObjectBuilder().add("user", colleague.toString())
                .add("organization", other.toString()).add("jti", foreignIdentity.tokenId().toString())
                .add("factor_id", foreignIdentity.proof().factor().toString()).build().toString();
        checkEvent(request("/auth/logout", foreignSelector, staleToken, 204), "IAM_LOGOUT", user, org,
                staleIdentity.tokenId());
        request("/auth/logout", "{}", staleToken, 401);
        request("/private", null, staleToken, 401);
        request("/organizations/" + other, null, staleToken, 401);
        request("/private", null, second, 200);
        // A failure to append the audit event must roll back the factor revocation.
        String audit = "tt.append_audit_event(uuid,uuid,text,uuid,uuid)";
        update("REVOKE EXECUTE ON FUNCTION " + audit + " FROM tt_app");
        try {
            var failedLogout = request("/auth/logout", "{}", second, 500);
            assertNoSuccess(failedLogout, "IAM_LOGOUT");
            problem(failedLogout.body(), 500, failedLogout.headers());
            request("/auth/me", null, second, 200);
            var failedRevocation = request("/auth/factor/revoke", "{}", second, 500);
            problem(failedRevocation.body(), 500, failedRevocation.headers());
            assertNoSuccess(failedRevocation, "IAM_FACTOR_REVOKED");
        } finally {
            update("GRANT EXECUTE ON FUNCTION " + audit + " TO tt_app");
        }
        request("/auth/me", null, second, 200);
        var revoked = request("/auth/factor/revoke", foreignSelector, second, 204);
        checkEvent(revoked, "IAM_FACTOR_REVOKED", user, org, identity.proof().factor());
        request("/auth/me", null, otherToken, 200);
        try (var stmt = operator.prepareStatement("SELECT count(*) FROM tt.totp_factor WHERE user_id=?")) {
            stmt.setObject(1, user);
            try (var row = stmt.executeQuery()) {
                row.next();
                assertEquals(0, row.getInt(1), "Factor deletion (HTTP " + revoked.statusCode() + ")");
            }
        }
        assertEquals(204, revoked.statusCode());
        request("/auth/me", null, second, 401);
        request("/private", null, second, 401);
        login(email, password, 202);
        login(email, password, TotpFactor.code(seed,step()), 401);
        byte[] replacement = enroll(user);
        // Alter one tag byte in this disposable fixture. GCM must fail before accepting the step.
        String flipTag = "UPDATE tt.totp_factor SET ciphertext=set_byte(ciphertext,47,"
                + "get_byte(ciphertext,47) # 1) WHERE user_id=?";
        update(flipTag, user);
        try {
            credentials(email, password, TotpFactor.code(replacement, step()), 503);
        } finally {
            update(flipTag, user);
        }
        try {
            String renewed = login(email, password, TotpFactor.code(replacement, step()), 200);
            request("/auth/me", null, renewed, 200);
            request("/auth/me", null, second, 401);
        } finally {
            java.util.Arrays.fill(replacement, (byte) 0);
        }
        for (int n = 0; n < 21; n++) {
            String json = Json.createObjectBuilder().add("email", UUID.randomUUID()+"@example.invalid")
                    .add("password", password).build().toString();
            var req = HttpRequest.newBuilder(URI.create("https://localhost:8443/api/auth/login"))
                    .header("Content-Type", "application/json").POST(HttpRequest.BodyPublishers.ofString(json)).build();
            var response = client.send(req, HttpResponse.BodyHandlers.discarding());
            if (response.statusCode() == 429) {
                assertEquals("no-store", response.headers().firstValue("Cache-Control").orElse(""));
                return;
            }
            assertEquals(401, response.statusCode());
        }
        fail("Quota par origine non appliqué");
    }
}
