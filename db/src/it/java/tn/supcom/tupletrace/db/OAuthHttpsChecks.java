package tn.supcom.tupletrace.db;

import jakarta.json.Json;
import jakarta.json.JsonObject;
import tn.supcom.tupletrace.security.PasswordAccounts;
import tn.supcom.tupletrace.security.TotpFactor;
import tn.supcom.tupletrace.security.oauth.OAuthSecret;
import tn.supcom.tupletrace.security.oauth.Pkce;


import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import java.io.StringReader;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.*;
import java.nio.file.Path;
import java.security.KeyStore;
import java.sql.*;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.time.*;
import java.util.*;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

/** Runs on the first (production-profile) CI deployment, before the legacy loopback checks. */
public final class OAuthHttpsChecks {
    private static final String BASE = "https://localhost:8443/api";
    private static final String CALLBACK = "https://client.example.invalid/oauth/callback";
    private final HttpClient http;
    private final Connection db;
    private final String state = OAuthSecret.generate().value();
    private final String verifier = OAuthSecret.generate().value();
    private final UUID user;
    private final String email;
    private final String password = Objects.requireNonNull(System.getenv("TT_OWNER_PASSWORD"));
    private String cookie;

    private OAuthHttpsChecks(Connection db, HttpClient http) {
        this(db, http, UUID.randomUUID());
    }

    private OAuthHttpsChecks(Connection db, HttpClient http, UUID user) {
        this.db = db;
        this.http = http;
        this.user = user;
        this.email = user + "@example.invalid";
    }

    public static void main(String[] args) throws Exception {
        var trust = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        trust.init(KeyStore.getInstance(Path.of(args[0]).toFile(), (char[]) null));
        var tls = SSLContext.getInstance("TLS");
        tls.init(null, trust.getTrustManagers(), null);
        var http = HttpClient.newBuilder().sslContext(tls).connectTimeout(Duration.ofSeconds(5))
                .followRedirects(HttpClient.Redirect.NEVER).build();
        try (var db = DriverManager.getConnection(System.getenv("TT_JDBC_URL"), "tt_migrator",
                System.getenv("TT_MIGRATION_PASSWORD")); var q = db.createStatement();
             var rows = q.executeQuery("SELECT current_database(),current_user")) {
            assertTrue(rows.next() && "tupletrace_test".equals(rows.getString(1)) && "tt_migrator".equals(rows.getString(2)));
            if (args.length == 2 && "--distribution-contract".equals(args[1])) {
                new OAuthHttpsChecks(db, http).contractRoutes();
                return;
            }
            if (args.length == 2 && "--distribution-concurrency".equals(args[1])) {
                new OAuthHttpsChecks(db, http).distributionConcurrency();
                return;
            }
            if (args.length == 2 && "--investigation-flow".equals(args[1])) {
                new OAuthHttpsChecks(db, http).investigationFlow();
                return;
            }
            new OAuthHttpsChecks(db, http).verify();
            new OAuthHttpsChecks(db, http).organizationBoundary();
            new OAuthHttpsChecks(db, http).datasetBoundary();
            new OAuthHttpsChecks(db, http).distributionBoundary();
            new OAuthHttpsChecks(db, http).recoveryBoundary();
            new OAuthHttpsChecks(db, http).iamAccessBoundary();
            new OAuthHttpsChecks(db, http).revokeSessions();
            new OAuthHttpsChecks(db, http).investigationBoundary();
        }
    }

    private static String form(Map<String,String> p) {
        return p.entrySet().stream().map(e -> URLEncoder.encode(e.getKey(), UTF_8) + "=" +
                URLEncoder.encode(e.getValue(), UTF_8)).collect(Collectors.joining("&"));
    }

    private HttpResponse<String> send(String path, Map<String,String> fields, String bearer, int expected) throws Exception {
        var b = HttpRequest.newBuilder(URI.create(BASE + path)).timeout(Duration.ofSeconds(15));
        if (fields != null) b.header("Content-Type","application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(form(fields)));
        if (path.equals("/oauth/token")) b.header("Origin","https://client.example.invalid");
        if (bearer != null) b.header("Authorization", "Bearer " + bearer);
        if (cookie != null && path.equals("/oauth/interaction")) b.header("Cookie", cookie);
        var response = http.send(b.build(), HttpResponse.BodyHandlers.ofString());
        assertEquals(expected, response.statusCode(), path.split("\\?",2)[0]);
        assertEquals("no-store", response.headers().firstValue("Cache-Control").orElse(""));
        if (path.equals("/oauth/token")) assertEquals("https://client.example.invalid",
                response.headers().firstValue("Access-Control-Allow-Origin").orElse(""));
        return response;
    }

    private static JsonObject json(HttpResponse<String> res) {
        try (var reader = Json.createReader(new StringReader(res.body()))) { return reader.readObject(); }
    }

    private static String location(HttpResponse<String> res) { return res.headers().firstValue("Location").orElseThrow(); }
    private static String csrf(HttpResponse<String> page) {
        var matcher = Pattern.compile("name=csrf value=\"([A-Za-z0-9_-]{43})\"").matcher(page.body());
        assertTrue(matcher.find(), "Missing server form");
        return matcher.group(1);
    }

    private String start(String scope) throws Exception {
        var params = new HashMap<>(Map.of("client_id","tupletrace-pwa","redirect_uri",CALLBACK,"state",state,
                "response_type","code","code_challenge_method","S256","code_challenge",Pkce.challenge(verifier)));
        if (scope != null) params.put("scope", scope);
        var response = send("/oauth/authorize?" + form(params), null, null, 303);
        assertEquals("/api/oauth/interaction", location(response));
        var matches = response.headers().allValues("Set-Cookie").stream()
                .filter(h -> h.startsWith("__Host-tt-oauth=")).toList();
        assertEquals(1, matches.size(), "Expected exactly one OAuth interaction cookie");
        var parts = matches.getFirst().split(";");
        var attributes = Arrays.stream(parts).skip(1).map(String::trim)
                .map(s -> s.toLowerCase(Locale.ROOT)).toList();
        for (String required : List.of("secure", "httponly", "samesite=lax", "path=/", "max-age=300")) {
            assertTrue(attributes.contains(required), "Missing OAuth cookie attribute: " + required);
        }
        assertFalse(attributes.stream().anyMatch(a -> a.startsWith("domain=")), "Unexpected Domain");
        cookie = parts[0];
        return csrf(send("/oauth/interaction", null, null, 200));
    }

    private void sql(String sql, Object... args) throws SQLException {
        try (var q = db.prepareStatement(sql)) {
            for (int i=0; i<args.length; i++) q.setObject(i+1, args[i]);
            q.execute();
        }
    }

    private void malformedRequests() throws Exception {
        String document = "{\"email\":\"first@example.invalid\"}";
        byte[] broken = document.getBytes(UTF_8);
        broken[10] = (byte) 0xff;
        for (byte[] invalid : List.of(broken, document.getBytes(java.nio.charset.StandardCharsets.UTF_16LE),
                document.replace("first", "\\u0000").getBytes(UTF_8),
                document.replace("first", "\\ud800").getBytes(UTF_8),
                (document + " ".repeat(8193 - document.length())).getBytes(UTF_8))) {
            var request = HttpRequest.newBuilder(URI.create(BASE + "/iam/access/request-reset"))
                    .timeout(Duration.ofSeconds(15)).header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofByteArray(invalid)).build();
            var response = http.send(request, HttpResponse.BodyHandlers.ofString());
            assertEquals(400, response.statusCode());
            AccountApiChecks.problem(response.body(), 400, response.headers());
        }
        var unsupported = HttpRequest.newBuilder(URI.create(BASE + "/iam/access/request-reset"))
                .timeout(Duration.ofSeconds(15)).header("Content-Type", "application/json; charset=UTF-16")
                .POST(HttpRequest.BodyPublishers.ofString(document)).build();
        var refusal = http.send(unsupported, HttpResponse.BodyHandlers.ofString());
        assertEquals(415, refusal.statusCode());
        AccountApiChecks.problem(refusal.body(), 415, refusal.headers());
        var boundary = HttpRequest.newBuilder(URI.create(BASE + "/iam/access/request-reset"))
                .timeout(Duration.ofSeconds(15)).header("Content-Type", "application/json; charset=UTF-8")
                .POST(HttpRequest.BodyPublishers.ofString(document + " ".repeat(8192 - document.length()))).build();
        assertEquals(202, http.send(boundary, HttpResponse.BodyHandlers.discarding()).statusCode());
        var ambiguous = HttpRequest.newBuilder(URI.create(BASE + "/auth/me"))
                .timeout(Duration.ofSeconds(15)).header("Origin", "https://client.example.invalid")
                .header("Access-Control-Request-Method", "GET")
                .header("Access-Control-Request-Headers", "authorization")
                .header("Access-Control-Request-Headers", "X-Forbidden")
                .method("OPTIONS", HttpRequest.BodyPublishers.noBody()).build();
        var denied = http.send(ambiguous, HttpResponse.BodyHandlers.ofString());
        assertEquals(403, denied.statusCode());
        assertTrue(denied.headers().firstValue("Access-Control-Allow-Methods").isEmpty());
        AccountApiChecks.problem(denied.body(), 403, denied.headers());

        for (String body : List.of("{\"email\":\"first@example.invalid\",\"email\":\"last@example.invalid\"}",
                "{\"email\":\"first@example.invalid\"}{}", "{\"email\":null}")) {
            var request = HttpRequest.newBuilder(URI.create(BASE + "/iam/access/request-reset"))
                    .timeout(Duration.ofSeconds(15)).header("Content-Type","application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(body)).build();
            var response = http.send(request, HttpResponse.BodyHandlers.ofString());
            assertEquals(400, response.statusCode());
            AccountApiChecks.problem(response.body(),400,response.headers());
        }
        for (String origin : List.of("https://client.example.invalid","https://unknown.invalid")) {
            var request = HttpRequest.newBuilder(URI.create(BASE + "/oauth/token"))
                    .timeout(Duration.ofSeconds(15)).header("Origin",origin)
                    .header("Content-Type","application/x-www-form-urlencoded")
                    .POST(HttpRequest.BodyPublishers.ofString("code=%GG")).build();
            var res = http.send(request,HttpResponse.BodyHandlers.ofString());
            assertEquals(400,res.statusCode());
            assertEquals("invalid_request",json(res).getString("error"));
            var allowed = res.headers().firstValue("Access-Control-Allow-Origin");
            assertEquals(origin.equals("https://client.example.invalid") ? Optional.of(origin) : Optional.empty(),allowed);
            assertTrue(res.headers().allValues("Vary").stream().flatMap(v -> Arrays.stream(v.split(",")))
                    .anyMatch(v -> v.strip().equalsIgnoreCase("Origin")));
        }
        var p = new HashMap<>(Map.of("client_id","tupletrace-pwa","redirect_uri",CALLBACK,
                "response_type","code","code_challenge_method","S256","code_challenge",Pkce.challenge(verifier)));
        assertEquals(CALLBACK+"?error=invalid_request",location(send("/oauth/authorize?"+form(p),null,null,303)));
        for (String bad : List.of("é","a\rb","\u007f","x".repeat(513))) {
            p.put("state",bad);
            assertEquals(CALLBACK+"?error=invalid_request",location(send("/oauth/authorize?"+form(p),null,null,303)));
        }
    }

    private byte[] enrollOwner(UUID org) throws Exception {
        return enrollWithTotp(org, "PROPRIETAIRE");
    }

    private byte[] enrollWithTotp(UUID org, String role) throws Exception {
        sql("INSERT INTO tt.organization(id,name,status) VALUES (?,'OAuth HTTPS','ACTIVE')",org);
        sql("INSERT INTO tt.app_user(id,email,organization_id,status) VALUES (?,?,?,'ACTIVE')",user,email,org);
        PasswordAccounts.enroll(db,user,password.toCharArray());
        sql("INSERT INTO tt.role_assignment(organization_id,user_id,role_name) VALUES (?,?,?)",org,user,role);
        var seed = Base64.getDecoder().decode(System.getenv("TT_OWNER_SEED"));
        TotpFactor.enroll(db,user,seed);
        return seed;
    }

    private String factorState() throws SQLException {
        try (var q=db.prepareStatement("SELECT last_step FROM tt.totp_factor WHERE user_id=?")) {
            q.setObject(1,user);
            try (var r=q.executeQuery()) { assertTrue(r.next()); return r.getString(1); }
        }
    }

    private void organizationBoundary() throws Exception {
        UUID org = UUID.randomUUID(), foreign = UUID.randomUUID();
        byte[] seed = enrollWithTotp(org, "AUDITEUR");
        sql("INSERT INTO tt.organization(id,name,status) VALUES (?,'Foreign fixture','ACTIVE')", foreign);
        String path = "/organizations/" + org;
        var preflight = HttpRequest.newBuilder(URI.create(BASE + path)).timeout(Duration.ofSeconds(10))
                .header("Origin", "https://client.example.invalid").header("Access-Control-Request-Method", "GET")
                .header("Access-Control-Request-Headers", "Authorization")
                .method("OPTIONS", HttpRequest.BodyPublishers.noBody()).build();
        var cors = http.send(preflight, HttpResponse.BodyHandlers.discarding());
        assertEquals(204, cors.statusCode());
        assertEquals("https://client.example.invalid", cors.headers().firstValue("Access-Control-Allow-Origin").orElse(""));

        var exchange = authorizationCode("organizations:read", TotpFactor.code(seed, Instant.now().getEpochSecond()/30));
        var wrong = new HashMap<>(exchange);
        wrong.put("code_verifier", OAuthSecret.generate().value());
        assertEquals("invalid_grant", json(send("/oauth/token", wrong, null, 400)).getString("error"));
        var token = json(send("/oauth/token", exchange, null, 200));
        assertEquals("organizations:read", token.getString("scope"));
        String bearer = token.getString("access_token");
        assertEquals(org.toString(), json(send(path, null, bearer, 200)).getString("id"));
        for (UUID target : List.of(foreign, UUID.randomUUID())) {
            var denied = send("/organizations/" + target, null, bearer, 404);
            AccountApiChecks.problem(denied.body(), 404, denied.headers());
            assertAudit(denied, "IAM_ORGANIZATION_NOT_FOUND", user);
        }

        sql("DELETE FROM tt.role_assignment WHERE user_id=? AND role_name='AUDITEUR'", user);
        try {
            assertAudit(send(path, null, bearer, 403), "IAM_AUTHORIZATION_DENIED", user);
        } finally {
            sql("INSERT INTO tt.role_assignment(organization_id,user_id,role_name) VALUES (?,?,'AUDITEUR')", org, user);
        }
        String policy = "SELECT tt.rbac_set_permission('AUDITEUR','organizations:read',?,?)";
        try {
            sql(policy, false, UUID.randomUUID());
            assertAudit(send(path, null, bearer, 403), "IAM_AUTHORIZATION_DENIED", user);
        } finally {
            sql(policy, true, UUID.randomUUID());
        }
        assertEquals(org.toString(), json(send(path, null, bearer, 200)).getString("id"));
        assertEquals("invalid_grant", json(send("/oauth/token", exchange, null, 400)).getString("error"));
        send(path, null, bearer, 401);

        var unscoped = new OAuthHttpsChecks(db, http);
        UUID unscopedOrg = UUID.randomUUID();
        var unscopedSeed = unscoped.enrollWithTotp(unscopedOrg, "AUDITEUR");
        var unscopedToken = unscoped.tokenFor(null, totp(unscopedSeed));
        assertFalse(unscopedToken.containsKey("scope"));
        unscoped.send("/organizations/" + unscopedOrg, null,
                unscopedToken.getString("access_token"), 403);

        var pending = new OAuthHttpsChecks(db, http);
        byte[] pendingSeed = pending.enrollWithTotp(UUID.randomUUID(), "AUDITEUR");
        String login = pending.start("organizations:read");
        pending.send("/oauth/interaction", Map.of("csrf", login, "action", "login", "email", pending.email,
                "password", pending.password, "otp", TotpFactor.code(pendingSeed, Instant.now().getEpochSecond()/30)),
                null, 303);
        String consent = csrf(pending.send("/oauth/interaction", null, null, 200));
        var exchanging = new OAuthHttpsChecks(db, http);
        byte[] exchangeSeed = exchanging.enrollWithTotp(UUID.randomUUID(), "AUDITEUR");
        var pendingExchange = exchanging.authorizationCode("organizations:read",
                TotpFactor.code(exchangeSeed, Instant.now().getEpochSecond()/30));
        try {
            sql(policy, false, UUID.randomUUID());
            var denial = pending.send("/oauth/interaction", Map.of("csrf", consent, "action", "allow"), null, 303);
            assertEquals(CALLBACK + "?error=access_denied&state=" + pending.state, location(denial));
            assertEquals("invalid_grant", json(exchanging.send("/oauth/token", pendingExchange, null, 400)).getString("error"));
        } finally {
            sql(policy, true, UUID.randomUUID());
        }
    }

    private void datasetBoundary() throws Exception {
        var seed = enrollOwner(UUID.randomUUID());
        String csrf = start("datasets:import");
        var login = Map.of("csrf",csrf,"action","login","email",email,"password",password,
                "otp",TotpFactor.code(seed,Instant.now().getEpochSecond()/30));
        // Fail the mandatory audit after accept_totp has tentatively advanced the factor.
        String before = factorState();
        sql("CREATE FUNCTION tt.ci_fail_mfa_audit() RETURNS trigger LANGUAGE plpgsql AS $$ "
                + "BEGIN RAISE EXCEPTION 'fixture'; END $$");
        try {
            sql("CREATE TRIGGER ci_fail_mfa BEFORE INSERT ON tt.audit_event FOR EACH ROW "
                    + "WHEN (NEW.event_type='MFA_SUCCEEDED') EXECUTE FUNCTION tt.ci_fail_mfa_audit()");
            try {
                send("/oauth/interaction",login,null,503);
                assertEquals(before,factorState());
            } finally { sql("DROP TRIGGER ci_fail_mfa ON tt.audit_event"); }
        } finally { sql("DROP FUNCTION tt.ci_fail_mfa_audit()"); }
        var accepted = send("/oauth/interaction",login,null,303);
        assertAudit(accepted,"MFA_SUCCEEDED",user);
        String consent = csrf(send("/oauth/interaction",null,null,200));
        String redirect = location(send("/oauth/interaction",Map.of("csrf",consent,"action","allow"),null,303));
        String code = redirect.substring((CALLBACK+"?code=").length(),redirect.indexOf("&state="));
        var token = json(send("/oauth/token",Map.of("grant_type","authorization_code","client_id","tupletrace-pwa",
                "redirect_uri",CALLBACK,"code",code,"code_verifier",verifier),null,200));
        assertEquals("datasets:import",token.getString("scope"));
        String bearer = token.getString("access_token");
        send("/datasets",Map.of(),bearer,415); // Import handler is deployed: a non-multipart body is refused with 415.
        for (var route : List.of("GET /datasets","PUT /datasets","POST /datasets/import","GET /datasets/123")) {
            var parts = route.split(" ");
            var request = HttpRequest.newBuilder(URI.create(BASE+parts[1])).timeout(Duration.ofSeconds(15))
                    .header("Authorization","Bearer "+bearer).method(parts[0],HttpRequest.BodyPublishers.noBody()).build();
            assertEquals(403,http.send(request,HttpResponse.BodyHandlers.discarding()).statusCode(),route);
        }
        sql("DELETE FROM tt.role_assignment WHERE user_id=? AND role_name='PROPRIETAIRE'",user);
        send("/datasets",Map.of(),bearer,403);

        var read=new OAuthHttpsChecks(db,http);
        byte[] readSeed=read.enrollOwner(UUID.randomUUID());
        String readBearer=read.tokenFor("datasets:read",TotpFactor.code(readSeed,Instant.now().getEpochSecond()/30))
                .getString("access_token");
        send("/auth/me", null, readBearer, 403);
        assertDatasetStatus("GET","/datasets",readBearer,200); // GET list is implemented: an owner without datasets gets an empty list.
        // Keep exactly the same signed token while changing only PostgreSQL policy.
        String policy = "SELECT tt.rbac_set_permission('PROPRIETAIRE','datasets:read',?,?)";
        try {
            sql(policy, false, UUID.randomUUID());
            assertDatasetStatus("GET", "/datasets", readBearer, 403);
        } finally {
            sql(policy, true, UUID.randomUUID());
        }
        assertDatasetStatus("GET", "/datasets", readBearer, 200);
        try {
            sql("REVOKE EXECUTE ON FUNCTION tt.rbac_permissions(uuid,uuid) FROM tt_app");
            assertDatasetStatus("GET", "/datasets", readBearer, 503);
        } finally {
            sql("GRANT EXECUTE ON FUNCTION tt.rbac_permissions(uuid,uuid) TO tt_app");
        }
        // Authentication stays healthy while the dataset query fails inside the resource.
        try {
            sql("REVOKE SELECT ON tt.dataset FROM tt_app");
            assertDatasetRetryAfter(readBearer);
        } finally {
            sql("GRANT SELECT ON tt.dataset TO tt_app");
        }
        assertDatasetStatus("GET","/datasets/"+UUID.randomUUID(),readBearer,404);
        assertDatasetStatus("GET","/datasets/not-a-uuid",readBearer,403);
        assertDatasetStatus("POST","/datasets",readBearer,403);
        assertDatasetStatus("POST","/datasets/"+UUID.randomUUID()+"/protect",readBearer,403);

        var protect=new OAuthHttpsChecks(db,http);
        byte[] protectSeed=protect.enrollOwner(UUID.randomUUID());
        String protectBearer=protect.tokenFor("datasets:protect",TotpFactor.code(protectSeed,Instant.now().getEpochSecond()/30))
                .getString("access_token");
        assertDatasetStatus("POST","/datasets/"+UUID.randomUUID()+"/protect",protectBearer,404);
        assertDatasetStatus("GET","/datasets",protectBearer,403);
        assertDatasetStatus("POST","/datasets",protectBearer,403);
        assertDatasetStatus("POST","/datasets/"+UUID.randomUUID()+"/unknown",protectBearer,403);

        var wrongRole=new OAuthHttpsChecks(db,http);
        byte[] memberSeed=wrongRole.enrollOrdinaryMember();
        String memberBearer=wrongRole.tokenFor("datasets:import",TotpFactor.code(memberSeed,Instant.now().getEpochSecond()/30))
                .getString("access_token");
        assertDatasetStatus("POST","/datasets",memberBearer,403);
    }

    private void assertDatasetStatus(String method,String path,String bearer,int expected) throws Exception {
        var request=HttpRequest.newBuilder(URI.create(BASE+path)).timeout(Duration.ofSeconds(15))
                .header("Authorization","Bearer "+bearer).method(method,HttpRequest.BodyPublishers.noBody()).build();
        var response=http.send(request,HttpResponse.BodyHandlers.ofString());
        assertEquals(expected,response.statusCode(),method+" "+path);
        assertEquals("no-store",response.headers().firstValue("Cache-Control").orElse(""));
    }

    private void assertDatasetRetryAfter(String bearer) throws Exception {
        String acceptedOrigin = "https://client.example.invalid";
        for (String origin : List.of(acceptedOrigin, "https://foreign.example.invalid")) {
            var request = HttpRequest.newBuilder(URI.create(BASE + "/datasets")).timeout(Duration.ofSeconds(15))
                    .header("Authorization", "Bearer " + bearer).header("Origin", origin).GET().build();
            var response = http.send(request, HttpResponse.BodyHandlers.discarding());
            assertEquals(503, response.statusCode());
            assertTrue(Integer.parseInt(response.headers().firstValue("Retry-After").orElseThrow()) > 0);
            if (origin.equals(acceptedOrigin)) {
                assertEquals(origin, response.headers().firstValue("Access-Control-Allow-Origin").orElseThrow());
                var exposed = String.join(",", response.headers().allValues("Access-Control-Expose-Headers"));
                var names = Arrays.stream(exposed.split(",")).map(String::strip)
                        .map(name -> name.toLowerCase(Locale.ROOT)).collect(Collectors.toSet());
                assertEquals(Set.of("x-correlation-id", "retry-after"), names);
            } else {
                assertTrue(response.headers().allValues("Access-Control-Allow-Origin").isEmpty());
                assertTrue(response.headers().allValues("Access-Control-Expose-Headers").isEmpty());
            }
        }
    }

    private byte[] enrollOrdinaryMember() throws Exception {
        UUID org=UUID.randomUUID();
        sql("INSERT INTO tt.organization(id,name,status) VALUES (?,'Recovery HTTPS','ACTIVE')",org);
        sql("INSERT INTO tt.app_user(id,email,organization_id,status) VALUES (?,?,?,'ACTIVE')",user,email,org);
        PasswordAccounts.enroll(db,user,password.toCharArray());
        sql("INSERT INTO tt.role_assignment(organization_id,user_id,role_name) VALUES (?,?,'DESTINATAIRE')",org,user);
        byte[] seed=Base64.getDecoder().decode(System.getenv("TT_OWNER_SEED"));
        TotpFactor.enroll(db,user,seed);
        return seed;
    }

    private JsonObject tokenFor(String scope,String otp) throws Exception {
        return json(send("/oauth/token", authorizationCode(scope, otp), null, 200));
    }

    private Map<String,String> authorizationCode(String scope, String otp) throws Exception {
        String loginCsrf=start(scope);
        send("/oauth/interaction",Map.of("csrf",loginCsrf,"action","login","email",email,
                "password",password,"otp",otp),null,303);
        String consent=csrf(send("/oauth/interaction",null,null,200));
        String callback=location(send("/oauth/interaction",Map.of("csrf",consent,"action","allow"),null,303));
        assertTrue(callback.startsWith(CALLBACK+"?code=") && callback.endsWith("&state="+state));
        String code=callback.substring(callback.indexOf("?code=")+6,callback.indexOf("&state="));
        return Map.of("grant_type","authorization_code","client_id","tupletrace-pwa",
                "redirect_uri",CALLBACK,"code",code,"code_verifier",verifier);
    }

    private void distributionBoundary() throws Exception {
        String distribution = "/distributions/" + UUID.randomUUID();
        String copy = "/copies/" + UUID.randomUUID();
        String profile = "/recipients/" + UUID.randomUUID();
        String marker = "synthetic-private-download-header";
        for (var route : List.of("GET /recipients", "POST /recipients", "GET " + profile, "POST " + profile + "/revoke",
                "POST " + distribution + "/cancel", "GET /distributions",
                "POST /distributions", "GET " + distribution, "POST " + distribution + "/validate",
                "POST " + distribution + "/revoke", "GET /copies", "POST " + copy + "/links",
                "GET " + copy + "/download")) {
            var parts = route.split(" ");
            var anonymous = distributionRequest(parts[0], parts[1], null, marker);
            assertEquals(401, anonymous.statusCode(), route);
            assertEquals("Bearer realm=\"TupleTrace\"", anonymous.headers().firstValue("WWW-Authenticate").orElseThrow());
            assertFalse(anonymous.body().contains(marker));
            assertTrue(anonymous.headers().firstValue("X-Download-Token").isEmpty());
        }
        var origin = "https://client.example.invalid";
        var cors = distributionPreflight(origin, "GET", copy + "/download", "Authorization, X-Download-Token");
        assertEquals(204, cors.statusCode());
        assertEquals(origin, cors.headers().firstValue("Access-Control-Allow-Origin").orElseThrow());
        assertTrue(cors.headers().firstValue("Access-Control-Allow-Headers").orElse("").contains("X-Download-Token"));
        assertEquals(403, distributionPreflight(origin, "POST", copy + "/links", "X-Download-Token").statusCode());
        assertEquals(204, distributionPreflight(origin, "POST", distribution + "/cancel", "Authorization").statusCode());
        assertEquals(204, distributionPreflight(origin, "POST", profile + "/revoke", "Authorization").statusCode());
        assertEquals(403, distributionPreflight(origin, "GET", profile + "/revoke", "Authorization").statusCode());
        var untrusted = distributionPreflight("https://untrusted.invalid", "GET", copy + "/download", "X-Download-Token");
        assertEquals(403, untrusted.statusCode());
        assertTrue(untrusted.headers().firstValue("Access-Control-Allow-Origin").isEmpty());

        var manager = new OAuthHttpsChecks(db, http);
        var org = UUID.randomUUID();
        manager.enrollManager(org);
        var recipients = manager.distributionBearer("recipients:manage", "");
        // Lots 3b-1, 3b-2 and 3b-3: recipients, preparation, validation, revocation and copies are served. An empty
        // body is refused with 400; validate and revoke on an unknown distribution receive 404.
        assertEquals(200, distributionRequest("GET", "/recipients", recipients, null).statusCode());
        assertEquals(400, distributionRequest("POST", "/recipients", recipients, null).statusCode());
        assertEquals(403, distributionRequest("PUT", "/recipients", recipients, null).statusCode());
        var preparation = manager.distributionBearer("distributions:prepare", "");
        assertEquals(400, distributionRequest("POST", "/distributions", preparation, null).statusCode());
        assertEquals(200, distributionRequest("GET", "/distributions", preparation, null).statusCode());
        assertEquals(404, distributionRequest("GET", distribution, preparation, null).statusCode());
        assertEquals(403, distributionRequest("POST", distribution + "/validate", preparation, null).statusCode());
        assertEquals(403, distributionRequest("POST", distribution + "/revoke", preparation, null).statusCode());
        assertEquals(404, distributionRequest("POST", distribution + "/cancel", preparation, null).statusCode());
        assertEquals(404, distributionRequest("GET", profile, recipients, null).statusCode());
        assertEquals(404, distributionRequest("POST", profile + "/revoke", recipients, null).statusCode());
        assertEquals(403, distributionRequest("POST", profile + "/revoke", preparation, null).statusCode());
        assertEquals(403, distributionRequest("POST", distribution + "/cancel", recipients, null).statusCode());
        var pendingExchange = manager.authorizationCode("distributions:prepare", "");
        manager.sql("DELETE FROM tt.role_assignment WHERE user_id=? AND role_name='GESTIONNAIRE'", manager.user);
        assertEquals("invalid_grant", json(manager.send("/oauth/token", pendingExchange, null, 400)).getString("error"));
        assertEquals(403, distributionRequest("GET", distribution, preparation, null).statusCode());

        var owner = new OAuthHttpsChecks(db, http);
        var ownerSeed = owner.enrollOwner(UUID.randomUUID());
        var validation = owner.distributionBearer("distributions:validate", totp(ownerSeed));
        assertEquals(200, distributionRequest("GET", "/distributions", validation, null).statusCode());
        assertEquals(404, distributionRequest("GET", distribution, validation, null).statusCode());
        assertEquals(404, distributionRequest("POST", distribution + "/validate", validation, null).statusCode());
        assertEquals(404, distributionRequest("POST", distribution + "/revoke", validation, null).statusCode());
        assertEquals(403, distributionRequest("POST", "/distributions", validation, null).statusCode());
        assertEquals(404, distributionRequest("POST", distribution + "/cancel", validation, null).statusCode());
        var otherOwner = new OAuthHttpsChecks(db, http);
        var otherSeed = otherOwner.enrollOwner(UUID.randomUUID());
        var refused = otherOwner.send("/oauth/interaction", Map.of("csrf", otherOwner.start("recipients:manage"),
                "action", "login", "email", otherOwner.email, "password", otherOwner.password, "otp", totp(otherSeed)), null, 303);
        assertEquals(CALLBACK + "?error=access_denied&state=" + otherOwner.state, location(refused));
        otherOwner.assertAudit(refused, "OAUTH_AUTHORIZATION_DENIED", otherOwner.user);

        var delegated = new OAuthHttpsChecks(db, http);
        var delegatedSeed = delegated.enrollWithTotp(UUID.randomUUID(), "ENQUETEUR");
        String policy = "SELECT tt.rbac_set_permission('ENQUETEUR','recipients:manage',?,?)";
        try {
            sql(policy, true, UUID.randomUUID());
            var denied = delegated.send("/oauth/interaction", Map.of("csrf", delegated.start("recipients:manage"),
                    "action", "login", "email", delegated.email, "password", delegated.password,
                    "otp", totp(delegatedSeed)), null, 303);
            assertEquals(CALLBACK + "?error=access_denied&state=" + delegated.state, location(denied));
            delegated.assertAudit(denied, "OAUTH_AUTHORIZATION_DENIED", delegated.user);
        } finally {
            sql(policy, false, UUID.randomUUID());
        }

        var recipient = new OAuthHttpsChecks(db, http);
        var recipientSeed = recipient.enrollOrdinaryMember();
        var downloads = recipient.distributionBearer("copies:download", totp(recipientSeed));
        assertEquals(200, distributionRequest("GET", "/copies", downloads, null).statusCode());
        assertEquals(400, distributionRequest("POST", copy + "/links", downloads, null).statusCode());
        var download = distributionRequest("GET", copy + "/download", downloads, marker);
        assertEquals(404, download.statusCode());
        assertFalse(download.body().contains(marker));
        assertTrue(download.headers().firstValue("X-Download-Token").isEmpty());
        assertEquals(403, distributionRequest("GET", "/copies/mine", downloads, null).statusCode());
        assertEquals(403, distributionRequest("GET", copy + "/links", downloads, null).statusCode());
    }

    private void revokeDuringRead(String path, String bearer, boolean logout) throws Exception {
        String change = "SELECT tt.rbac_set_permission('GESTIONNAIRE','recipients:manage',?,?)";
        db.setAutoCommit(false);
        try {
            if (logout) {
                sql("SELECT id FROM tt.rbac_role_permission WHERE role_name='GESTIONNAIRE' "
                        + "AND permission='recipients:manage' FOR UPDATE");
            } else {
                sql(change, false, UUID.randomUUID());
            }
            var request = HttpRequest.newBuilder(URI.create(BASE + path)).timeout(Duration.ofSeconds(20))
                    .header("Authorization", "Bearer " + bearer).GET().build();
            var pending = http.sendAsync(request, HttpResponse.BodyHandlers.ofString());
            await(() -> {
                try (var q = db.createStatement(); var rows = q.executeQuery(
                        "SELECT EXISTS (SELECT FROM pg_stat_activity WHERE pg_backend_pid() = ANY(pg_blocking_pids(pid)))")) {
                    return rows.next() && rows.getBoolean(1);
                }
            }, Duration.ofSeconds(10), "business decision waiting for policy change");
            if (logout) send("/auth/logout", Map.of(), bearer, 204);
            db.commit();
            assertEquals(403, pending.get().statusCode());
            assertEquals(logout ? 401 : 403, distributionRequest("GET", path, bearer, null).statusCode());
        } finally {
            db.rollback();
            db.setAutoCommit(true);
            if (!logout) sql(change, true, UUID.randomUUID());
        }
        if (!logout) assertEquals(200, distributionRequest("GET", path, bearer, null).statusCode());
    }

    private void contractRoutes() throws Exception {
        UUID org = UUID.randomUUID(), dest = UUID.randomUUID(), item = UUID.randomUUID();
        enrollManager(org);
        String manage = distributionBearer("recipients:manage", "");
        String prepare = distributionBearer("distributions:prepare", "");
        sql("INSERT INTO tt.app_user(id,organization_id,email,status) VALUES (?,?,?,'ACTIVE')", dest,org,dest+"@example.invalid");
        sql("INSERT INTO tt.role_assignment VALUES (?,?,'DESTINATAIRE')",org,dest);
        sql("INSERT INTO tt.recipient(id,organization_id,user_id,purpose,valid_until,created_by) VALUES (?,?,?,'qualification',now()+interval '1 day',?)",item,org,dest,user);
        String path="/recipients/"+item;
        revokeDuringRead(path, manage, false);
        revokeDuringRead(path, distributionBearer("recipients:manage", ""), true);
        var read=distributionRequest("GET",path,manage,null);
        assertEquals(200,read.statusCode());
        try(var q=db.prepareStatement("SELECT count(*) FROM tt.audit_event WHERE correlation_id=?")) {
            q.setObject(1,UUID.fromString(read.headers().firstValue("X-Correlation-ID").orElseThrow()));
            try(var rows=q.executeQuery()){assertTrue(rows.next());assertEquals(0,rows.getInt(1));}
        }
        var foreign=new OAuthHttpsChecks(db,http);
        foreign.enrollManager(UUID.randomUUID());
        String foreignManage=foreign.distributionBearer("recipients:manage","");
        assertEquals(404,distributionRequest("GET",path,foreignManage,null).statusCode());
        assertEquals(404,distributionRequest("POST",path+"/revoke",foreignManage,null).statusCode());
        assertEquals(400,distributionRequest("GET",path+"?unexpected=1",manage,null).statusCode());
        var revoked=distributionRequest("POST",path+"/revoke",manage,null);
        assertEquals(200,revoked.statusCode());
        assertAudit(revoked,"RECIPIENT_REVOKED",user);
        assertEquals(409,distributionRequest("POST",path+"/revoke",manage,null).statusCode());

        var owner=new OAuthHttpsChecks(db,http);
        sql("INSERT INTO tt.app_user(id,organization_id,email,status) VALUES (?,?,?,'ACTIVE')",owner.user,org,owner.email);
        PasswordAccounts.enroll(db,owner.user,password.toCharArray());
        sql("INSERT INTO tt.role_assignment VALUES (?,?,'PROPRIETAIRE')",org,owner.user);
        byte[] seed=Base64.getDecoder().decode(System.getenv("TT_OWNER_SEED"));
        TotpFactor.enroll(db,owner.user,seed);
        String validate=owner.distributionBearer("distributions:validate",totp(seed));
        UUID dataset=UUID.randomUUID(), original=UUID.randomUUID(), version=UUID.randomUUID();
        sql("INSERT INTO tt.dataset(id,organization_id,name,created_by) VALUES (?,?,'fixture',?)",dataset,org,owner.user);
        sql("INSERT INTO tt.dataset_schema(organization_id,dataset_id,schema_version) VALUES (?,?,1)",org,dataset);
        String addVersion="INSERT INTO tt.dataset_version(id,organization_id,dataset_id,version_no,schema_version,kind,parent_version_id,row_count,content_sha256,storage_ref,key_version,format_version,created_by) VALUES (?,?,?,?,1,?,?,1,decode(repeat('00',32),'hex'),?,1,1,?)";
        sql(addVersion,original,org,dataset,1,"ORIGINAL",null,UUID.randomUUID()+".ttseg",owner.user);
        sql(addVersion,version,org,dataset,2,"PROTECTED",original,UUID.randomUUID()+".ttseg",owner.user);
        var otherOwner = new OAuthHttpsChecks(db, http);
        var otherSeed = otherOwner.enrollOwner(UUID.randomUUID());
        String otherRead = otherOwner.tokenFor("datasets:read", totp(otherSeed)).getString("access_token");
        send("/datasets/" + dataset, null, otherRead, 404);
        send("/datasets?organization_id=" + org, null, otherRead, 400);
        assertFalse(send("/datasets", null, otherRead, 200).body().contains(dataset.toString()));
        String foreignPrepare=foreign.distributionBearer("distributions:prepare","");
        for (String bearer : List.of(prepare,validate)) {
            UUID id=UUID.randomUUID();
            sql("INSERT INTO tt.distribution(id,organization_id,dataset_id,version_id,prepared_by) VALUES (?,?,?,?,?)",id,org,dataset,version,user);
            assertEquals(404, distributionRequest("GET", "/distributions/" + id, foreignPrepare, null).statusCode());
            var list = distributionRequest("GET", "/distributions", foreignPrepare, null);
            assertEquals(200, list.statusCode());
            assertFalse(list.body().contains(id.toString()));
            String action="/distributions/"+id+"/cancel";
            assertEquals(404,distributionRequest("POST",action,foreignPrepare,null).statusCode());
            var result=distributionRequest("POST",action,bearer,null);
            assertEquals(200,result.statusCode());
            assertEquals("FAILED",json(result).getString("state"));
            assertEquals("CANCELLED",json(result).getString("failureCode"));
            assertAudit(result,"DISTRIBUTION_FAILED",bearer.equals(prepare)?user:owner.user);
            assertEquals(409,distributionRequest("POST",action,bearer,null).statusCode());
        }
    }


    /** HTTPS et PostgreSQL réel : verrou du registre pendant la transaction de validation finale. */
    private void distributionConcurrency() throws Exception {
        UUID org = UUID.randomUUID(), destination = UUID.randomUUID(), recipient = UUID.randomUUID();
        enrollManager(org);
        String prepare = distributionBearer("distributions:prepare", "");
        var validator = ownerMember(org);
        String validate = validator.distributionBearer("distributions:validate", totp(ownerSeed()));
        var importer = ownerMember(org);
        String importBearer = importer.distributionBearer("datasets:import", totp(ownerSeed()));
        var protector = ownerMember(org);
        String protectBearer = protector.distributionBearer("datasets:protect", totp(ownerSeed()));
        var foreign = new OAuthHttpsChecks(db, http);
        foreign.enrollManager(UUID.randomUUID());
        String foreignPrepare = foreign.distributionBearer("distributions:prepare", "");

        var config = """
                {"format":"COMMA_DOT","columns":[
                  {"name":"record_id","type":"INTEGER","role":"CLE"},
                  {"name":"sensor_id","type":"CATEGORY","role":"INTERDIT"},
                  {"name":"temperature","type":"DECIMAL","precision":5,"scale":2,
                   "role":"ELIGIBLE","tolerance":0.05,"step":0.01}]}
                """;
        var csv = new StringBuilder("record_id,sensor_id,temperature\n");
        var random = new Random(org.getLeastSignificantBits());
        for (int i = 0; i < 600; i++) {
            csv.append(i).append(",S1,")
                    .append(java.math.BigDecimal.valueOf(random.nextInt(-4000, 6001), 2)).append('\n');
        }
        String boundary = "TTConcurrency" + UUID.randomUUID().toString().replace("-", "");
        String body = "--" + boundary + "\r\nContent-Disposition: form-data; name=\"config\"\r\n\r\n"
                + config + "\r\n--" + boundary
                + "\r\nContent-Disposition: form-data; name=\"file\"; filename=\"synthetic.csv\""
                + "\r\nContent-Type: text/csv\r\n\r\n" + csv + "\r\n--" + boundary + "--\r\n";
        var imported = http.send(HttpRequest.newBuilder(URI.create(BASE + "/datasets"))
                .timeout(Duration.ofSeconds(30)).header("Authorization", "Bearer " + importBearer)
                .header("Content-Type", "multipart/form-data; boundary=" + boundary)
                .POST(HttpRequest.BodyPublishers.ofString(body)).build(), HttpResponse.BodyHandlers.ofString());
        assertEquals(201, imported.statusCode(), "synthetic HTTPS import");
        UUID dataset = UUID.fromString(json(imported).getString("id"));
        assertEquals(201, distributionRequest("POST", "/datasets/" + dataset + "/protect",
                protectBearer, null).statusCode(), "synthetic HTTPS protection");
        UUID protectedVersion;
        try (var query = db.prepareStatement("SELECT id FROM tt.dataset_version "
                + "WHERE dataset_id=? AND kind='PROTECTED'")) {
            query.setObject(1, dataset);
            try (var rows = query.executeQuery()) { assertTrue(rows.next()); protectedVersion = rows.getObject(1, UUID.class); }
        }
        sql("INSERT INTO tt.app_user(id,email,organization_id,status) VALUES (?,?,?,'ACTIVE')",
                destination, destination + "@example.invalid", org);
        sql("INSERT INTO tt.role_assignment VALUES (?,?,'DESTINATAIRE')", org, destination);
        sql("INSERT INTO tt.recipient(id,organization_id,user_id,purpose,valid_until,created_by) "
                + "VALUES (?,?,?,'qualification',statement_timestamp()+interval '1 day',?)",
                recipient, org, destination, user);
        sql("INSERT INTO tt.signing_key_version(organization_id,purpose,version,store_alias,status) "
                + "VALUES (?,'REGISTRY',1,'tt-registry-concurrency','ACTIVE')", org);
        UUID distribution = UUID.randomUUID();
        sql("INSERT INTO tt.distribution(id,organization_id,dataset_id,version_id,prepared_by) "
                + "VALUES (?,?,?,?,?)", distribution, org, dataset, protectedVersion, user);
        sql("INSERT INTO tt.distribution_recipient(organization_id,distribution_id,recipient_id,quota) "
                + "VALUES (?,?,?,2)", org, distribution, recipient);

        String path = "/distributions/" + distribution;
        try (var blocker = DriverManager.getConnection(System.getenv("TT_JDBC_URL"), "tt_migrator",
                System.getenv("TT_MIGRATION_PASSWORD"))) {
            blocker.setAutoCommit(false);
            int blockerPid;
            try (var query = blocker.createStatement(); var rows = query.executeQuery("SELECT pg_backend_pid()")) {
                assertTrue(rows.next()); blockerPid = rows.getInt(1);
            }
            try (var lock = blocker.createStatement()) {
                lock.execute("LOCK TABLE tt.registry_entry IN ACCESS EXCLUSIVE MODE");
            }
            try {
                assertEquals(202, distributionRequest("POST", path + "/validate", validate, null).statusCode());
                await(() -> {
                    try (var query = db.prepareStatement("SELECT EXISTS (SELECT FROM pg_stat_activity "
                            + "WHERE pid <> ? AND ? = ANY(pg_blocking_pids(pid)))")) {
                        query.setInt(1, blockerPid); query.setInt(2, blockerPid);
                        try (var rows = query.executeQuery()) { rows.next(); return rows.getBoolean(1); }
                    }
                }, Duration.ofSeconds(45), "validation blocked by registry lock");
                assertEquals(409, distributionRequest("POST", path + "/cancel", prepare, null).statusCode());
                assertEquals(409, distributionRequest("POST", path + "/cancel", validate, null).statusCode());
                assertEquals(404, distributionRequest("POST", path + "/cancel", foreignPrepare, null).statusCode());
                assertEquals(404, distributionRequest("POST", "/distributions/" + UUID.randomUUID()
                        + "/cancel", foreignPrepare, null).statusCode());
                assertEquals(0, auditCount(distribution, "DISTRIBUTION_FAILED"));
            } finally {
                blocker.rollback();
            }
        }
        await(() -> "VALIDATED".equals(distributionState(distribution)), Duration.ofSeconds(60),
                "validation completed after lock release");
        assertEquals(1, auditCount(distribution, "DISTRIBUTION_VALIDATED"));
        assertEquals(0, auditCount(distribution, "DISTRIBUTION_FAILED"));
    }

    /**
     * Frontières de la route d'enquête (V20 + ressource métier), sans clé : 401 sans jeton ; CORS ; scope refusé
     * à un non-enquêteur ; 404 identique pour un jeu absent ou d'une autre organisation, sans audit ; 415, 400 et
     * 403 ; permission ou rôle retirés avec le même jeton signé : 403 audité.
     */
    private void investigationBoundary() throws Exception {
        String target = "/investigations/" + UUID.randomUUID();
        var anonymous = investigationRequest(target, null, "text/csv", "id,t\n1,2.00\n");
        assertEquals(401, anonymous.statusCode());
        assertEquals("Bearer realm=\"TupleTrace\"", anonymous.headers().firstValue("WWW-Authenticate").orElseThrow());
        var origin = "https://client.example.invalid";
        assertEquals(204, distributionPreflight(origin, "POST", target, "Authorization, Content-Type").statusCode());
        assertEquals(403, distributionPreflight(origin, "GET", target, "Authorization").statusCode());

        var owner = new OAuthHttpsChecks(db, http);
        var ownerSeed = owner.enrollOwner(UUID.randomUUID());
        var refused = owner.send("/oauth/interaction", Map.of("csrf", owner.start("investigations:run"), "action", "login",
                "email", owner.email, "password", owner.password, "otp", totp(ownerSeed)), null, 303);
        assertEquals(CALLBACK + "?error=access_denied&state=" + owner.state, location(refused));
        owner.assertAudit(refused, "OAUTH_AUTHORIZATION_DENIED", owner.user);

        UUID org = UUID.randomUUID();
        byte[] seed = enrollWithTotp(org, "ENQUETEUR");
        String bearer = distributionBearer("investigations:run", totp(seed));
        var absent = investigationRequest(target, bearer, "text/csv", "id,t\n1,2.00\n");
        assertEquals(404, absent.statusCode());
        assertEquals(0, auditCountFor(absent));
        UUID foreignOrg = UUID.randomUUID(), foreignOwner = UUID.randomUUID(), foreignDataset = UUID.randomUUID();
        sql("INSERT INTO tt.organization(id,name,status) VALUES (?,'Investigation foreign','ACTIVE')", foreignOrg);
        sql("INSERT INTO tt.app_user(id,email,organization_id,status) VALUES (?,?,?,'ACTIVE')",
                foreignOwner, foreignOwner + "@example.invalid", foreignOrg);
        sql("INSERT INTO tt.dataset(id,organization_id,name,created_by) VALUES (?,?,'foreign',?)",
                foreignDataset, foreignOrg, foreignOwner);
        var foreign = investigationRequest("/investigations/" + foreignDataset, bearer, "text/csv", "id,t\n1,2.00\n");
        assertEquals(404, foreign.statusCode(), "jeu d'une autre organisation : même réponse qu'un jeu absent");
        assertEquals(0, auditCountFor(foreign));
        assertEquals(415, investigationRequest(target, bearer, "application/json", "{}").statusCode());
        assertEquals(400, investigationRequest(target + "?unexpected=1", bearer, "text/csv", "id\n").statusCode());
        assertEquals(403, distributionRequest("GET", target, bearer, null).statusCode());
        assertEquals(403, investigationRequest("/investigations", bearer, "text/csv", "id\n").statusCode());
        assertEquals(403, investigationRequest("/investigations/not-a-uuid", bearer, "text/csv", "id\n").statusCode());
        assertEquals(403, distributionRequest("GET", "/datasets", bearer, null).statusCode());

        String policy = "SELECT tt.rbac_set_permission('ENQUETEUR','investigations:run',?,?)";
        try {
            sql(policy, false, UUID.randomUUID());
            var denied = investigationRequest(target, bearer, "text/csv", "id\n");
            assertEquals(403, denied.statusCode());
            assertAudit(denied, "IAM_AUTHORIZATION_DENIED", user);
        } finally {
            sql(policy, true, UUID.randomUUID());
        }
        assertEquals(404, investigationRequest(target, bearer, "text/csv", "id,t\n1,2.00\n").statusCode());
        sql("DELETE FROM tt.role_assignment WHERE user_id=? AND role_name='ENQUETEUR'", user);
        try {
            var denied = investigationRequest(target, bearer, "text/csv", "id\n");
            assertEquals(403, denied.statusCode());
            assertAudit(denied, "IAM_AUTHORIZATION_DENIED", user);
        } finally {
            sql("INSERT INTO tt.role_assignment(organization_id,user_id,role_name) VALUES (?,?,'ENQUETEUR')", org, user);
        }
    }

    /**
     * Scénario métier de bout en bout par HTTPS, sur le WildFly et le PostgreSQL de la CI : import, protection,
     * destinataire, distribution, validation par un autre propriétaire, téléchargement par le destinataire, puis
     * enquête sur la copie qui a « fui ». Le rapport désigne la copie et son destinataire, sa signature se vérifie
     * avec le certificat REPORT (hors de TupleTrace), l'enquête est auditée, et une autre organisation reçoit 404.
     */
    private void investigationFlow() throws Exception {
        UUID org = UUID.randomUUID();
        enrollManager(org);
        String manage = distributionBearer("recipients:manage", "");
        String prepare = distributionBearer("distributions:prepare", "");
        var importer = ownerMember(org);
        String importBearer = importer.distributionBearer("datasets:import", totp(ownerSeed()));
        var protector = ownerMember(org);
        String protectBearer = protector.distributionBearer("datasets:protect", totp(ownerSeed()));
        var validator = ownerMember(org);
        String validate = validator.distributionBearer("distributions:validate", totp(ownerSeed()));
        sql("INSERT INTO tt.signing_key_version(organization_id,purpose,version,store_alias,status) "
                + "VALUES (?,'REGISTRY',1,'tt-registry-investigation','ACTIVE')", org);
        sql("INSERT INTO tt.signing_key_version(organization_id,purpose,version,store_alias,status) "
                + "VALUES (?,'REPORT',1,'tt-report-investigation','ACTIVE')", org);

        var config = """
                {"format":"COMMA_DOT","columns":[
                  {"name":"record_id","type":"INTEGER","role":"CLE"},
                  {"name":"sensor_id","type":"CATEGORY","role":"INTERDIT"},
                  {"name":"temperature","type":"DECIMAL","precision":5,"scale":2,
                   "role":"ELIGIBLE","tolerance":0.05,"step":0.01}]}
                """;
        var csv = new StringBuilder("record_id,sensor_id,temperature\n");
        var random = new Random(org.getLeastSignificantBits());
        for (int i = 0; i < 2000; i++) {
            csv.append(i).append(",S").append(i % 7).append(',')
                    .append(java.math.BigDecimal.valueOf(random.nextInt(-4000, 6001), 2)).append('\n');
        }
        String boundary = "TTInvestigation" + UUID.randomUUID().toString().replace("-", "");
        String multipart = "--" + boundary + "\r\nContent-Disposition: form-data; name=\"config\"\r\n\r\n"
                + config + "\r\n--" + boundary
                + "\r\nContent-Disposition: form-data; name=\"file\"; filename=\"synthetic.csv\""
                + "\r\nContent-Type: text/csv\r\n\r\n" + csv + "\r\n--" + boundary + "--\r\n";
        var imported = http.send(HttpRequest.newBuilder(URI.create(BASE + "/datasets"))
                .timeout(Duration.ofSeconds(30)).header("Authorization", "Bearer " + importBearer)
                .header("Content-Type", "multipart/form-data; boundary=" + boundary)
                .POST(HttpRequest.BodyPublishers.ofString(multipart)).build(), HttpResponse.BodyHandlers.ofString());
        assertEquals(201, imported.statusCode(), "synthetic HTTPS import");
        UUID dataset = UUID.fromString(json(imported).getString("id"));
        assertEquals(201, distributionRequest("POST", "/datasets/" + dataset + "/protect", protectBearer, null)
                .statusCode(), "synthetic HTTPS protection");

        var recipientAccount = new OAuthHttpsChecks(db, http);
        sql("INSERT INTO tt.app_user(id,email,organization_id,status) VALUES (?,?,?,'ACTIVE')",
                recipientAccount.user, recipientAccount.email, org);
        PasswordAccounts.enroll(db, recipientAccount.user, password.toCharArray());
        sql("INSERT INTO tt.role_assignment VALUES (?,?,'DESTINATAIRE')", org, recipientAccount.user);
        TotpFactor.enroll(db, recipientAccount.user, ownerSeed());
        var profile = postJson("/recipients", manage, Json.createObjectBuilder()
                .add("userId", recipientAccount.user.toString()).add("purpose", "qualification")
                .add("validUntil", Instant.now().plus(Duration.ofDays(30)).toString()).build().toString());
        assertEquals(201, profile.statusCode(), "recipient profile");
        String recipientId = json(profile).getString("id");
        var prepared = postJson("/distributions", prepare, "{\"datasetId\":\"" + dataset + "\",\"recipients\":[{"
                + "\"recipientId\":\"" + recipientId + "\",\"quota\":2}]}");
        assertEquals(201, prepared.statusCode(), "distribution prepared");
        UUID distribution = UUID.fromString(json(prepared).getString("id"));
        assertEquals(202, distributionRequest("POST", "/distributions/" + distribution + "/validate", validate, null)
                .statusCode());
        await(() -> "VALIDATED".equals(distributionState(distribution)), Duration.ofSeconds(90), "validation");

        String downloads = recipientAccount.distributionBearer("copies:download", totp(ownerSeed()));
        var listed = distributionRequest("GET", "/copies", downloads, null);
        assertEquals(200, listed.statusCode());
        String copy;
        try (var reader = Json.createReader(new StringReader(listed.body()))) {
            var copies = reader.readArray();
            assertEquals(1, copies.size());
            copy = copies.getJsonObject(0).getString("id");
        }
        var link = postJson("/copies/" + copy + "/links", downloads, "{\"maxUses\":1,\"ttlMinutes\":10}");
        assertEquals(201, link.statusCode());
        var foreignRecipient = new OAuthHttpsChecks(db, http);
        var foreignSeed = foreignRecipient.enrollOrdinaryMember();
        String foreignDownloads = foreignRecipient.distributionBearer("copies:download", totp(foreignSeed));
        assertFalse(send("/copies", null, foreignDownloads, 200).body().contains(copy));
        assertEquals(404, postJson("/copies/" + copy + "/links", foreignDownloads,
                "{\"maxUses\":1,\"ttlMinutes\":10}").statusCode());
        assertEquals(404, distributionRequest("GET", "/copies/" + copy + "/download", foreignDownloads,
                json(link).getString("token")).statusCode());
        var downloaded = distributionRequest("GET", "/copies/" + copy + "/download", downloads,
                json(link).getString("token"));
        assertEquals(200, downloaded.statusCode());
        var lines = new ArrayList<>(downloaded.body().lines().toList());
        var leak = new StringBuilder(lines.removeFirst()).append('\n');
        Collections.reverse(lines);
        lines.forEach(line -> leak.append(line).append('\n'));

        var investigator = new OAuthHttpsChecks(db, http);
        sql("INSERT INTO tt.app_user(id,email,organization_id,status) VALUES (?,?,?,'ACTIVE')",
                investigator.user, investigator.email, org);
        PasswordAccounts.enroll(db, investigator.user, password.toCharArray());
        sql("INSERT INTO tt.role_assignment VALUES (?,?,'ENQUETEUR')", org, investigator.user);
        TotpFactor.enroll(db, investigator.user, ownerSeed());
        String investigate = investigator.distributionBearer("investigations:run", totp(ownerSeed()));
        var result = investigationRequest("/investigations/" + dataset, investigate, "text/csv", leak.toString());
        assertEquals(200, result.statusCode(), "investigation");
        var body = json(result);
        var report = body.getJsonObject("report");
        assertEquals("COPY_IDENTIFIED", report.getString("conclusion"));
        var identified = report.getJsonObject("identification").getJsonObject("copy");
        assertEquals(copy, identified.getString("copyId"));
        assertEquals(recipientId, identified.getString("recipientId"));
        assertEquals(distribution.toString(), identified.getString("distributionId"));
        assertTrue(identified.getJsonObject("registry").getBoolean("signatureVerified"));
        assertAudit(result, "INVESTIGATION_COMPLETED", investigator.user);

        // Vérification indépendante du rapport, avec le seul certificat REPORT (ops/investigation/README.md).
        var keyStore = KeyStore.getInstance("PKCS12");
        try (var in = java.nio.file.Files.newInputStream(Path.of(System.getenv("TT_KEY_DIR"), "tt-report-investigation.p12"))) {
            keyStore.load(in, System.getenv("TT_REPORT_KEYSTORE_PASSWORD").toCharArray());
        }
        var verifier = java.security.Signature.getInstance("Ed25519");
        verifier.initVerify(keyStore.getCertificate("tt-report-investigation").getPublicKey());
        verifier.update("TupleTrace investigation report v1".getBytes(java.nio.charset.StandardCharsets.US_ASCII));
        verifier.update((byte) 0);
        verifier.update(Base64.getDecoder().decode(body.getString("signedReport")));
        assertTrue(verifier.verify(Base64.getDecoder().decode(body.getJsonObject("signature").getString("value"))),
                "rapport signé par la clé REPORT");

        revokedDuringComputation(dataset, investigator, investigate, leak.toString());

        var outsider = new OAuthHttpsChecks(db, http);
        byte[] outsiderSeed = outsider.enrollWithTotp(UUID.randomUUID(), "ENQUETEUR");
        String outsiderBearer = outsider.distributionBearer("investigations:run", totp(outsiderSeed));
        var hidden = outsider.investigationRequest("/investigations/" + dataset, outsiderBearer, "text/csv",
                leak.toString());
        assertEquals(404, hidden.statusCode(), "jeu d'une autre organisation");
        assertEquals(0, auditCountFor(hidden));
    }

    /**
     * SR-AUZ-04 par HTTPS, pendant un calcul réel : une autre connexion verrouille tt.rbac_role_permission ;
     * l'enquête admise fait tout son calcul et s'arrête sur la revérification finale (tt.rbac_allowed). La
     * connexion bloquante révoque alors, puis valide. 1) Permission retirée : 403. 2) Session révoquée : 401.
     * Dans les deux cas, aucun rapport, ACCESS_DENIED audité et aucun INVESTIGATION_COMPLETED. Un 403 porte en
     * plus IAM_AUTHORIZATION_DENIED, écrit par le filtre IamAudit de l'IAM pour toute réponse 403.
     */
    private void revokedDuringComputation(UUID dataset, OAuthHttpsChecks investigator, String bearer, String extract)
            throws Exception {
        String policy = "SELECT tt.rbac_set_permission('ENQUETEUR','investigations:run',?,?)";
        try {
            var revoked = whileFinalCheckIsBlocked(dataset, bearer, extract, blocker -> {
                try (var q = blocker.prepareStatement(policy)) {
                    q.setBoolean(1, false);
                    q.setObject(2, UUID.randomUUID());
                    q.execute();
                }
            });
            assertEquals(403, revoked.statusCode(), "permission retirée pendant le calcul");
            assertAudit(revoked, "ACCESS_DENIED", investigator.user);
            assertAudit(revoked, "IAM_AUTHORIZATION_DENIED", investigator.user);
            assertEquals(0, auditCountFor(revoked, "INVESTIGATION_COMPLETED"), "aucune enquête terminée");
        } finally {
            sql(policy, true, UUID.randomUUID());
        }

        var expired = whileFinalCheckIsBlocked(dataset, bearer, extract, blocker -> {
            try (var q = blocker.prepareStatement("UPDATE tt.app_user SET sessions_revoked_at=clock_timestamp() WHERE id=?")) {
                q.setObject(1, investigator.user);
                assertEquals(1, q.executeUpdate());
            }
        });
        assertEquals(401, expired.statusCode(), "session révoquée pendant le calcul");
        assertAudit(expired, "ACCESS_DENIED", investigator.user);
        assertEquals(0, auditCountFor(expired, "INVESTIGATION_COMPLETED"), "aucune enquête terminée");
        assertEquals(401, investigationRequest("/investigations/" + dataset, bearer, "text/csv", extract).statusCode(),
                "le jeton de la session révoquée est refusé dès l'entrée");
    }

    @FunctionalInterface
    private interface Revocation { void apply(Connection blocker) throws SQLException; }

    /** Lance l'enquête, attend qu'elle soit bloquée sur la revérification finale, applique la révocation, valide. */
    private HttpResponse<String> whileFinalCheckIsBlocked(UUID dataset, String bearer, String extract,
                                                         Revocation revocation) throws Exception {
        try (var blocker = DriverManager.getConnection(System.getenv("TT_JDBC_URL"), "tt_migrator",
                System.getenv("TT_MIGRATION_PASSWORD"))) {
            blocker.setAutoCommit(false);
            int blockerPid;
            try (var query = blocker.createStatement(); var rows = query.executeQuery("SELECT pg_backend_pid()")) {
                assertTrue(rows.next()); blockerPid = rows.getInt(1);
            }
            try (var lock = blocker.createStatement()) {
                lock.execute("LOCK TABLE tt.rbac_role_permission IN EXCLUSIVE MODE");
            }
            java.util.concurrent.CompletableFuture<HttpResponse<String>> pending;
            try {
                pending = http.sendAsync(HttpRequest.newBuilder(URI.create(BASE + "/investigations/" + dataset))
                        .timeout(Duration.ofSeconds(120)).header("Authorization", "Bearer " + bearer)
                        .header("Content-Type", "text/csv").POST(HttpRequest.BodyPublishers.ofString(extract)).build(),
                        HttpResponse.BodyHandlers.ofString());
                await(() -> {
                    try (var query = db.prepareStatement("SELECT EXISTS (SELECT FROM pg_stat_activity "
                            + "WHERE pid <> ? AND ? = ANY(pg_blocking_pids(pid)))")) {
                        query.setInt(1, blockerPid); query.setInt(2, blockerPid);
                        try (var rows = query.executeQuery()) { rows.next(); return rows.getBoolean(1); }
                    }
                }, Duration.ofSeconds(90), "enquête arrêtée sur la revérification finale");
                revocation.apply(blocker);
                blocker.commit();
            } catch (Exception failure) {
                blocker.rollback();
                throw failure;
            }
            var response = pending.get(120, TimeUnit.SECONDS);
            assertEquals("no-store", response.headers().firstValue("Cache-Control").orElse(""));
            assertFalse(response.body().contains("signedReport"), "aucun rapport remis");
            return response;
        }
    }

    private HttpResponse<String> investigationRequest(String path, String bearer, String contentType, String body)
            throws Exception {
        var request = HttpRequest.newBuilder(URI.create(BASE + path)).timeout(Duration.ofSeconds(60))
                .header("Content-Type", contentType).POST(HttpRequest.BodyPublishers.ofString(body));
        if (bearer != null) request.header("Authorization", "Bearer " + bearer);
        var result = http.send(request.build(), HttpResponse.BodyHandlers.ofString());
        assertEquals("no-store", result.headers().firstValue("Cache-Control").orElse(""), path);
        return result;
    }

    private HttpResponse<String> postJson(String path, String bearer, String body) throws Exception {
        var request = HttpRequest.newBuilder(URI.create(BASE + path)).timeout(Duration.ofSeconds(15))
                .header("Authorization", "Bearer " + bearer).header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(body)).build();
        return http.send(request, HttpResponse.BodyHandlers.ofString());
    }

    /** Événements d'audit de ce type portant la corrélation de cette réponse. */
    private int auditCountFor(HttpResponse<String> response, String event) throws SQLException {
        try (var query = db.prepareStatement(
                "SELECT count(*) FROM tt.audit_event WHERE correlation_id=? AND event_type=?")) {
            query.setObject(1, UUID.fromString(response.headers().firstValue("X-Correlation-ID").orElseThrow()));
            query.setString(2, event);
            try (var rows = query.executeQuery()) { assertTrue(rows.next()); return rows.getInt(1); }
        }
    }

    /** Événements d'audit portant la corrélation de cette réponse. */
    private int auditCountFor(HttpResponse<String> response) throws SQLException {
        try (var query = db.prepareStatement("SELECT count(*) FROM tt.audit_event WHERE correlation_id=?")) {
            query.setObject(1, UUID.fromString(response.headers().firstValue("X-Correlation-ID").orElseThrow()));
            try (var rows = query.executeQuery()) { assertTrue(rows.next()); return rows.getInt(1); }
        }
    }

    private OAuthHttpsChecks ownerMember(UUID org) throws Exception {
        var owner = new OAuthHttpsChecks(db, http);
        sql("INSERT INTO tt.app_user(id,email,organization_id,status) VALUES (?,?,?,'ACTIVE')",
                owner.user, owner.email, org);
        PasswordAccounts.enroll(db, owner.user, password.toCharArray());
        sql("INSERT INTO tt.role_assignment VALUES (?,?,'PROPRIETAIRE')", org, owner.user);
        TotpFactor.enroll(db, owner.user, ownerSeed());
        return owner;
    }

    private static byte[] ownerSeed() {
        return Base64.getDecoder().decode(Objects.requireNonNull(System.getenv("TT_OWNER_SEED")));
    }

    @FunctionalInterface
    private interface CheckedCondition { boolean ready() throws Exception; }

    private static void await(CheckedCondition condition, Duration limit, String label) throws Exception {
        long deadline = System.nanoTime() + limit.toNanos();
        while (System.nanoTime() < deadline) {
            if (condition.ready()) return;
            new CountDownLatch(1).await(100, TimeUnit.MILLISECONDS);
        }
        fail("Timed out waiting for " + label);
    }

    private String distributionState(UUID distribution) throws SQLException {
        try (var query = db.prepareStatement("SELECT state FROM tt.distribution WHERE id=?")) {
            query.setObject(1, distribution);
            try (var rows = query.executeQuery()) { assertTrue(rows.next()); return rows.getString(1); }
        }
    }

    private int auditCount(UUID distribution, String event) throws SQLException {
        try (var query = db.prepareStatement("SELECT count(*) FROM tt.audit_event WHERE target_id=? AND event_type=?")) {
            query.setObject(1, distribution); query.setString(2, event);
            try (var rows = query.executeQuery()) { assertTrue(rows.next()); return rows.getInt(1); }
        }
    }
    private void enrollManager(UUID org) throws Exception {
        sql("INSERT INTO tt.organization(id,name,status) VALUES (?,'Distribution authorization HTTPS','ACTIVE')",org);
        sql("INSERT INTO tt.app_user(id,email,organization_id,status) VALUES (?,?,?,'ACTIVE')",user,email,org);
        PasswordAccounts.enroll(db,user,password.toCharArray());
        sql("INSERT INTO tt.role_assignment(organization_id,user_id,role_name) VALUES (?,?,'GESTIONNAIRE')",org,user);
    }

    private static String totp(byte[] seed) throws Exception {
        return TotpFactor.code(seed, Instant.now().getEpochSecond() / 30);
    }

    private String distributionBearer(String scope, String otp) throws Exception {
        var token = tokenFor(scope, otp);
        assertEquals(scope, token.getString("scope"));
        return token.getString("access_token");
    }

    private HttpResponse<String> distributionRequest(String method, String path, String bearer, String link) throws Exception {
        var request = HttpRequest.newBuilder(URI.create(BASE + path)).timeout(Duration.ofSeconds(15))
                .method(method, HttpRequest.BodyPublishers.noBody());
        if (bearer != null) request.header("Authorization", "Bearer " + bearer);
        if (link != null) request.header("X-Download-Token", link);
        var result = http.send(request.build(), HttpResponse.BodyHandlers.ofString());
        assertEquals("no-store", result.headers().firstValue("Cache-Control").orElse(""));
        return result;
    }

    private HttpResponse<Void> distributionPreflight(String origin, String method, String path, String headers) throws Exception {
        var request = HttpRequest.newBuilder(URI.create(BASE + path)).timeout(Duration.ofSeconds(15))
                .header("Origin", origin).header("Access-Control-Request-Method", method)
                .header("Access-Control-Request-Headers", headers)
                .method("OPTIONS", HttpRequest.BodyPublishers.noBody()).build();
        return http.send(request, HttpResponse.BodyHandlers.discarding());
    }

    private void recoveryBoundary() throws Exception {
        byte[] seed=enrollOrdinaryMember();
        String totp=TotpFactor.code(seed,Instant.now().getEpochSecond()/30);
        String recoveryBearer=tokenFor("iam:recovery",totp).getString("access_token");
        var rotate=HttpRequest.newBuilder(URI.create(BASE+"/iam/recovery"))
                .header("Authorization","Bearer "+recoveryBearer).header("Content-Type","application/json")
                .POST(HttpRequest.BodyPublishers.ofString(Json.createObjectBuilder()
                        .add("otp",TotpFactor.code(seed,Instant.now().getEpochSecond()/30+1)).build().toString()))
                .build();
        var rotated=http.send(rotate,HttpResponse.BodyHandlers.ofString());
        assertEquals(200,rotated.statusCode());
        assertEquals("no-store",rotated.headers().firstValue("Cache-Control").orElse(""));
        JsonObject body=json(rotated);
        var codes=body.getJsonArray("codes");
        assertEquals(8,codes.size());
        var unique=new HashSet<String>();
        for(int i=0;i<codes.size();i++) unique.add(codes.getString(i));
        assertEquals(8,unique.size());

        String recoveryCode=codes.getString(0);
        byte[] digest=tn.supcom.tupletrace.security.IamCredentials.digest(recoveryCode);
        try(var q=db.prepareStatement("SELECT count(*) FROM tt.iam_ticket WHERE subject=? AND purpose='recovery' AND digest=?")) {
            q.setObject(1,user); q.setBytes(2,digest);
            try(var r=q.executeQuery()) { assertTrue(r.next()); assertEquals(1,r.getInt(1)); }
        }

        var wrongScope=new OAuthHttpsChecks(db,http);
        String wrongScopeCsrf=wrongScope.start("iam:recovery");
        var recoveryScopeRefusal=wrongScope.send("/oauth/interaction",Map.of("csrf",wrongScopeCsrf,"action","login","email",email,
                "password",password,"otp",recoveryCode),null,401);
        assertAudit(recoveryScopeRefusal,"MFA_REFUSED",null);
        try(var q=db.prepareStatement("SELECT count(*) FROM tt.iam_ticket WHERE subject=? AND purpose='recovery' AND digest=?")) {
            q.setObject(1,user); q.setBytes(2,digest);
            try(var r=q.executeQuery()) { assertTrue(r.next()); assertEquals(1,r.getInt(1)); }
        }

        var recoveredFlow = new OAuthHttpsChecks(db, http, user);
        String recoveredBearer=recoveredFlow.tokenFor("profile",recoveryCode).getString("access_token");
        assertEquals(user.toString(),json(recoveredFlow.send("/auth/me",null,recoveredBearer,200)).getString("id"));
        try(var q=db.prepareStatement("SELECT used_recovery FROM tt.oauth_interaction WHERE subject=? AND state=?")) {
            q.setObject(1,user); q.setString(2,recoveredFlow.state);
            try(var r=q.executeQuery()) { assertTrue(r.next()); assertTrue(r.getBoolean(1)); assertFalse(r.next()); }
        }
        try(var q=db.prepareStatement("SELECT count(*) FROM tt.iam_ticket WHERE subject=? AND purpose='recovery' AND digest=?")) {
            q.setObject(1,user); q.setBytes(2,digest);
            try(var r=q.executeQuery()) { assertTrue(r.next()); assertEquals(0,r.getInt(1)); }
        }
        try(var q=db.prepareStatement("SELECT count(*) FROM tt.audit_event WHERE actor_id=? AND event_type='IAM_RECOVERY_CONSUMED'")) {
            q.setObject(1,user);
            try(var r=q.executeQuery()) { assertTrue(r.next()); assertEquals(1,r.getInt(1)); }
        }
        var rejectedRecoveryEndpoint=HttpRequest.newBuilder(URI.create(BASE+"/iam/recovery"))
                .header("Authorization","Bearer "+recoveredBearer).header("Content-Type","application/json")
                .POST(HttpRequest.BodyPublishers.ofString(Json.createObjectBuilder().add("otp",totp).build().toString()))
                .build();
        var rejectedRecovery=http.send(rejectedRecoveryEndpoint,HttpResponse.BodyHandlers.ofString());
        // Recovery evidence is not accepted for this endpoint.
        assertEquals(401,rejectedRecovery.statusCode());
        assertTrue(rejectedRecovery.headers().firstValue("WWW-Authenticate")
                .orElseThrow().startsWith("Bearer"));
        assertEquals("no-store",rejectedRecovery.headers().firstValue("Cache-Control").orElse(""));

        var reuse=new OAuthHttpsChecks(db,http);
        String csrf=reuse.start("profile");
        var refused=reuse.send("/oauth/interaction",Map.of("csrf",csrf,"action","login","email",email,
                "password",password,"otp",recoveryCode),null,401);
        assertAudit(refused,"MFA_REFUSED",null);
    }

    private void iamAccessBoundary() throws Exception {
        for(String address : List.of("absent-"+UUID.randomUUID()+"@example.invalid","invalid")) {
            var reset=HttpRequest.newBuilder(URI.create(BASE+"/iam/access/request-reset"))
                    .header("Content-Type","application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(Json.createObjectBuilder().add("email",address).build().toString()))
                    .build();
            var result=http.send(reset,HttpResponse.BodyHandlers.ofString());
            assertEquals(202,result.statusCode());
            assertTrue(result.body().isEmpty());
            assertEquals("no-store",result.headers().firstValue("Cache-Control").orElseThrow());
        }
        var admin=HttpRequest.newBuilder(URI.create(BASE+"/iam/admin/invite"))
                .header("Content-Type","application/json").POST(HttpRequest.BodyPublishers.ofString("{}")).build();
        var denied=http.send(admin,HttpResponse.BodyHandlers.ofString());
        assertEquals(401,denied.statusCode());
        assertTrue(denied.headers().firstValue("WWW-Authenticate").orElseThrow().startsWith("Bearer"));
    }

    private void revokeSessions() throws Exception {
        UUID org = UUID.randomUUID();
        var seed = enrollWithTotp(org,"ADMINISTRATEUR");
        var admin = tokenFor("iam:admin",TotpFactor.code(seed,Instant.now().getEpochSecond()/30))
                .getString("access_token");
        var member = new OAuthHttpsChecks(db,http);
        sql("INSERT INTO tt.app_user(id,email,organization_id,status) VALUES (?,?,?,'ACTIVE')",
                member.user,member.email,org);
        sql("INSERT INTO tt.role_assignment(organization_id,user_id,role_name) VALUES (?,?,'DESTINATAIRE')",
                org,member.user);
        PasswordAccounts.enroll(db,member.user,member.password.toCharArray());
        String first = member.tokenFor("profile","").getString("access_token");
        String second = member.tokenFor("profile","").getString("access_token");
        var pending = member.authorizationCode("profile","");
        var endpoint = HttpRequest.newBuilder(URI.create(BASE+"/iam/admin/revoke"))
                .timeout(Duration.ofSeconds(15)).header("Authorization","Bearer "+admin)
                .header("Content-Type","application/json");
        String body = Json.createObjectBuilder().add("user",member.user.toString()).build().toString();
        for (String malformed : List.of("{\"user\":\"1-1-1-1-1\"}", "{\"user\":\""+user+"\","+body.substring(1))) {
            var request = endpoint.POST(HttpRequest.BodyPublishers.ofString(malformed)).build();
            assertEquals(400,http.send(request,HttpResponse.BodyHandlers.discarding()).statusCode());
        }
        var outsider = new OAuthHttpsChecks(db, http);
        outsider.enrollManager(UUID.randomUUID());
        for (var target : List.of(user, outsider.user)) {
            String forbidden = Json.createObjectBuilder().add("user", target.toString()).build().toString();
            var denied = http.send(endpoint.POST(HttpRequest.BodyPublishers.ofString(forbidden)).build(),
                    HttpResponse.BodyHandlers.ofString());
            assertEquals(403, denied.statusCode());
            assertAudit(denied, "IAM_ADMIN_REFUSED", user);
        }
        for (String bearer : List.of(first,second)) send("/auth/me",null,bearer,200);
        var response = http.send(endpoint.POST(HttpRequest.BodyPublishers.ofString(body)).build(),
                HttpResponse.BodyHandlers.ofString());
        assertEquals(204,response.statusCode());
        assertAudit(response,"IAM_SESSIONS_REVOKED",user);
        for (String bearer : List.of(first,second))
            assertAudit(send("/auth/me",null,bearer,401),"IAM_ACCESS_REFUSED",null);
        assertEquals("invalid_grant",json(member.send("/oauth/token",pending,null,400)).getString("error"));
        String fresh = member.tokenFor("profile","").getString("access_token");
        send("/auth/me",null,fresh,200);
        send("/auth/logout",Map.of(),fresh,204);
        send("/auth/me",null,fresh,401);
    }

    private void verify() throws Exception {
        malformedRequests();
        var org = UUID.randomUUID();
        var seed = enrollOwner(org);
        var preflight = HttpRequest.newBuilder(URI.create(BASE + "/auth/me"))
                .header("Origin","https://client.example.invalid")
                .header("Access-Control-Request-Method","GET").header("Access-Control-Request-Headers","authorization")
                .method("OPTIONS",HttpRequest.BodyPublishers.noBody()).build();
        var cors = http.send(preflight,HttpResponse.BodyHandlers.discarding());
        assertEquals(204,cors.statusCode());
        assertEquals("https://client.example.invalid",cors.headers().firstValue("Access-Control-Allow-Origin").orElse(""));
        var unauthenticated = HttpRequest.newBuilder(URI.create(BASE + "/auth/me"))
                .header("Origin", "https://client.example.invalid").GET().build();
        var unauthorized = http.send(unauthenticated, HttpResponse.BodyHandlers.ofString());
        assertEquals(401, unauthorized.statusCode());
        assertEquals("Bearer realm=\"TupleTrace\"", unauthorized.headers().firstValue("WWW-Authenticate").orElseThrow());
        assertEquals("https://client.example.invalid",
                unauthorized.headers().firstValue("Access-Control-Allow-Origin").orElseThrow());
        AccountApiChecks.problem(unauthorized.body(), 401, unauthorized.headers());
        var legacy = HttpRequest.newBuilder(URI.create(BASE + "/auth/login?profile=isolated-development"))
                .header("Content-Type","application/json").header("X-TT-Profile","isolated-development")
                .POST(HttpRequest.BodyPublishers.ofString(Json.createObjectBuilder()
                        .add("email",email).add("password",password).add("otp",TotpFactor.code(seed,
                                Instant.now().getEpochSecond()/30)).build().toString())).build();
        var blocked = http.send(legacy, HttpResponse.BodyHandlers.ofString());
        assertEquals(404, blocked.statusCode());
        AccountApiChecks.problem(blocked.body(), 404, blocked.headers());

        var untrusted = send("/oauth/authorize?client_id=tupletrace-pwa&redirect_uri=https%3A%2F%2Funknown.invalid",
                null,null,400);
        assertTrue(untrusted.headers().firstValue("Location").isEmpty());
        assertEquals("invalid_request",json(untrusted).getString("error"));
        assertEquals("unsupported_grant_type",json(send("/oauth/token",Map.of("grant_type","password"),null,400))
                .getString("error"));
        String csrf = start("profile");
        var denied = send("/oauth/interaction",Map.of("csrf",csrf,"action","deny"),null,303);
        assertAudit(denied,"OAUTH_AUTHORIZATION_DENIED",null);
        assertTrue(location(denied).equals(CALLBACK+"?error=access_denied&state="+state));

        csrf = start("profile");
        var saved = cookie;
        cookie = null;
        send("/oauth/interaction",Map.of("csrf",csrf,"action","allow"),null,400);
        cookie = saved;
        send("/oauth/interaction",Map.of("csrf","incorrect","action","deny"),null,403);
        Map<String,String> login = new HashMap<>(Map.of("csrf",csrf,"action","login","email",email,
                "password",UUID.randomUUID().toString()));
        assertAudit(send("/oauth/interaction",login,null,401),"AUTHENTICATION_REFUSED",null);
        login.put("password",password);
        send("/oauth/interaction",login,null,202);
        long counter = Instant.now().getEpochSecond()/30;
        var plausible = new HashSet<String>();
        for (long step=counter-2; step<=counter+2; step++) plausible.add(TotpFactor.code(seed,step));
        String wrong = "000000";
        while (plausible.contains(wrong)) wrong = String.format(Locale.ROOT,"%06d",Integer.parseInt(wrong)+1);
        login.put("otp",wrong);
        assertAudit(send("/oauth/interaction",login,null,401),"MFA_REFUSED",null);
        login.put("otp",TotpFactor.code(seed,Instant.now().getEpochSecond()/30));
        var authenticated = send("/oauth/interaction",login,null,303);
        assertAudit(authenticated,"MFA_SUCCEEDED",user);
        assertAudit(authenticated,"AUTHENTICATION_SUCCEEDED",user);
        send("/oauth/interaction",Map.of("csrf",csrf,"action","allow"),null,403);
        var consent = csrf(send("/oauth/interaction",null,null,200));
        var approved = send("/oauth/interaction",Map.of("csrf",consent,"action","allow"),null,303);
        assertAudit(approved,"OAUTH_AUTHORIZATION_GRANTED",user);
        var callback = location(approved);
        assertTrue(callback.startsWith(CALLBACK+"?code=") && callback.endsWith("&state="+state));
        send("/oauth/interaction",Map.of("csrf",consent,"action","allow"),null,400);
        String code = callback.substring(callback.indexOf("?code=")+6,callback.indexOf("&state="));
        var exchange = new HashMap<>(Map.of("grant_type","authorization_code","client_id","tupletrace-pwa",
                "redirect_uri",CALLBACK,"code",code,"code_verifier",OAuthSecret.generate().value()));
        assertEquals("invalid_grant", json(send("/oauth/token",exchange,null,400)).getString("error"));
        exchange.put("code_verifier",verifier);
        rollbackAtCommit(exchange);
        checkStoredExchange(false,false);
        var issued = send("/oauth/token",exchange,null,200);
        checkStoredExchange(true,false);
        var token = json(issued);
        assertEquals("Bearer",token.getString("token_type"));
        assertEquals("profile",token.getString("scope"));
        assertTrue(token.getInt("expires_in") > 0 && token.getInt("expires_in") <= 900);
        String bearer = token.getString("access_token");
        assertTrue(bearer.startsWith("v4.public."));
        String binding = "UPDATE tt.oauth_interaction SET scope=? WHERE subject=? AND state=? AND phase='ISSUED'";
        try {
            sql(binding,"audit:read",user,state);
            var refused = send("/auth/me",null,bearer,401);
            assertAudit(refused,"IAM_ACCESS_REFUSED",null);
            AccountApiChecks.problem(refused.body(),401,refused.headers());
        } finally {
            sql(binding,"profile",user,state);
        }
        var ownerRoles = List.of("PROPRIETAIRE");
        var ownerPermissions = List.of("datasets:import", "datasets:protect", "datasets:read", "distributions:validate");
        AccountApiChecks.assertProfile(send("/auth/me", null, bearer, 200), user, org, ownerRoles, ownerPermissions);
        assertTrue(db.getAutoCommit(), "The policy change must be committed before the next HTTP request");
        String policy = "SELECT tt.rbac_set_permission('PROPRIETAIRE','datasets:read',?,?)";
        try {
            sql(policy, false, UUID.randomUUID());
            AccountApiChecks.assertProfile(send("/auth/me", null, bearer, 200), user, org, ownerRoles,
                    List.of("datasets:import", "datasets:protect", "distributions:validate"));
        } finally {
            sql(policy, true, UUID.randomUUID());
        }
        AccountApiChecks.assertProfile(send("/auth/me", null, bearer, 200), user, org, ownerRoles, ownerPermissions);
        String allowedOrigin = "https://client.example.invalid";
        var wrongScope = HttpRequest.newBuilder(URI.create(BASE + "/datasets"))
                .header("Authorization", "Bearer " + bearer).header("Origin", allowedOrigin).GET().build();
        var forbidden = http.send(wrongScope, HttpResponse.BodyHandlers.ofString());
        assertEquals(403, forbidden.statusCode());
        assertEquals("Bearer error=\"insufficient_scope\"",
                forbidden.headers().firstValue("WWW-Authenticate").orElseThrow());
        assertEquals(allowedOrigin, forbidden.headers().firstValue("Access-Control-Allow-Origin").orElseThrow());
        assertEquals("no-store", forbidden.headers().firstValue("Cache-Control").orElseThrow());
        AccountApiChecks.problem(forbidden.body(), 403, forbidden.headers());
        send("/datasets",Map.of(),bearer,403);
        send("/organizations/"+org,null,bearer,403);
        send("/auth/factor/revoke",Map.of(),bearer,403);
        try (var q = db.prepareStatement("SELECT count(*) FROM tt.audit_event WHERE event_type='OAUTH_TOKEN_ISSUED' "
                + "AND actor_id=? AND correlation_id=?")) {
            q.setObject(1,user);
            q.setObject(2,UUID.fromString(issued.headers().firstValue("X-Correlation-ID").orElseThrow()));
            try (var rows = q.executeQuery()) { assertTrue(rows.next()); assertEquals(1,rows.getInt(1)); }
        }
        var replay = send("/oauth/token",exchange,null,400);
        assertEquals("invalid_grant",json(replay).getString("error"));
        assertAudit(replay,"OAUTH_CODE_REUSED",null);
        checkStoredExchange(true,true);
        send("/auth/me",null,bearer,401);
    }

    private void assertAudit(HttpResponse<String> response,String event,UUID actor) throws SQLException {
        try (var q=db.prepareStatement("SELECT actor_id FROM tt.audit_event WHERE correlation_id=? AND event_type=?")) {
            q.setObject(1,UUID.fromString(response.headers().firstValue("X-Correlation-ID").orElseThrow()));
            q.setString(2,event);
            try (var r=q.executeQuery()) { assertTrue(r.next()); assertEquals(actor,r.getObject(1)); assertFalse(r.next()); }
        }
    }

    private void checkStoredExchange(boolean consumed, boolean revoked) throws SQLException {
        try (var q = db.prepareStatement("""
                SELECT c.consumed_at IS NOT NULL,c.token_id IS NOT NULL,c.token_expiry IS NOT NULL,
                       r.token_id IS NOT NULL, r.expires_at IS NOT DISTINCT FROM c.token_expiry
                FROM tt.oauth_interaction i JOIN tt.oauth_code c ON c.interaction_id=i.id
                LEFT JOIN tt.revoked_access_token r ON r.token_id=c.token_id
                WHERE i.subject=? AND i.state=?
                """)) {
            q.setObject(1,user);
            q.setString(2,state);
            try (var rows = q.executeQuery()) {
                assertTrue(rows.next());
                for (int i=1; i<=3; i++) assertEquals(consumed,rows.getBoolean(i));
                assertEquals(revoked,rows.getBoolean(4));
                if (revoked) assertTrue(rows.getBoolean(5));
                assertFalse(rows.next());
            }
        }
    }

    private void rollbackAtCommit(Map<String,String> exchange) throws Exception {
        // A deferred trigger fails only at transaction completion, after signing and audit.
        sql("CREATE FUNCTION tt.ci_oauth_rollback() RETURNS trigger LANGUAGE plpgsql AS $$ "
                + "BEGIN RAISE EXCEPTION 'CI rollback'; END $$");
        try {
            sql("CREATE CONSTRAINT TRIGGER ci_oauth_rollback AFTER INSERT ON tt.audit_event "
                    + "DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.event_type='OAUTH_TOKEN_ISSUED') "
                    + "EXECUTE FUNCTION tt.ci_oauth_rollback()");
            try {
                var response = send("/oauth/token",exchange,null,503);
                var failed = json(response);
                try (var q = db.prepareStatement("SELECT count(*) FROM tt.audit_event WHERE correlation_id=?")) {
                    q.setObject(1,UUID.fromString(response.headers().firstValue("X-Correlation-ID").orElseThrow()));
                    try (var rows = q.executeQuery()) { assertTrue(rows.next()); assertEquals(0,rows.getInt(1)); }
                }
                assertEquals(Set.of("error"),failed.keySet());
                assertEquals("temporarily_unavailable",failed.getString("error"));
            } finally { sql("DROP TRIGGER ci_oauth_rollback ON tt.audit_event"); }
        } finally { sql("DROP FUNCTION tt.ci_oauth_rollback()"); }
    }
}
