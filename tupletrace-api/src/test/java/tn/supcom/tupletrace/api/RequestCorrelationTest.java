package tn.supcom.tupletrace.api;

import jakarta.security.enterprise.AuthenticationStatus;
import jakarta.security.enterprise.authentication.mechanism.http.HttpMessageContext;
import jakarta.servlet.ServletRequestWrapper;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.ws.rs.container.ContainerResponseContext;
import jakarta.ws.rs.core.MultivaluedHashMap;
import org.junit.jupiter.api.Test;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.util.*;
import java.util.concurrent.*;

import tn.supcom.tupletrace.security.AccessTokens;
import static org.junit.jupiter.api.Assertions.*;

class RequestCorrelationTest {
    private static <T> T stub(Class<T> type, InvocationHandler handler) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type}, handler));
    }

    private static HttpServletRequest request() {
        return request(Map.of());
    }

    private static HttpServletRequest request(Map<String, String> incoming) {
        return request("/api/private", incoming);
    }

    private static HttpServletRequest request(String path, Map<String, String> incoming) {
        var attributes = new HashMap<String, Object>();
        return stub(HttpServletRequest.class, (proxy, method, args) -> switch (method.getName()) {
            case "getAttribute" -> attributes.get(args[0]);
            case "setAttribute" -> attributes.put((String) args[0], args[1]);
            case "getHeader" -> incoming.get(args[0]);
            case "getHeaders" -> Collections.enumeration(incoming.containsKey(args[0])
                    ? List.of(incoming.get(args[0])) : List.of());
            case "getRequestURI" -> path;
            case "getMethod" -> "GET";
            case "getContextPath" -> "";
            case "getServletPath" -> "/api";
            case "getPathInfo" -> path.substring("/api".length());
            default -> throw new AssertionError(method);
        });
    }

    @Test void sharesOneUuidAcrossWrappersAndConcurrentReaders() throws Exception {
        var first = request();
        var second = request();
        var start = new CountDownLatch(1);
        try (var pool = Executors.newFixedThreadPool(8)) {
            var results = new ArrayList<Future<UUID>>();
            for (int i = 0; i < 32; i++) {
                var wrapper = new ServletRequestWrapper(i % 2 == 0 ? first : second);
                results.add(pool.submit(() -> {
                    start.await();
                    return RequestCorrelation.current(wrapper);
                }));
            }
            start.countDown();
            for (int i = 0; i < results.size(); i++) {
                assertEquals(RequestCorrelation.current(i % 2 == 0 ? first : second), results.get(i).get());
            }
        }
        UUID id = RequestCorrelation.current(first);
        assertEquals(4, id.version());
        assertEquals(id, UUID.fromString(id.toString()));
        assertNotEquals(id, RequestCorrelation.current(second));
    }

    @Test void responseAddsOnlyTheTrustedHeader() throws Exception {
        var headers = new MultivaluedHashMap<String, Object>();
        headers.putSingle("Cache-Control", "no-store");
        var response = stub(ContainerResponseContext.class, (p, method, args) -> {
            if (method.getName().equals("getHeaders")) return headers;
            throw new AssertionError(method);
        });
        var audit = new IamAudit();
        audit.request = request();
        audit.filter(null, response);
        assertEquals(List.of(RequestCorrelation.current(audit.request).toString()), headers.get(RequestCorrelation.HEADER));
        assertEquals("no-store", headers.getFirst("Cache-Control"));
    }

    @Test void twoAuditAppendsBindTheRequestUuid() throws Exception {
        var bound = new ArrayList<UUID>();
        var parameters = new HashMap<Integer, Object>();
        var writes = new ArrayList<Map<Integer, Object>>();
        var statement = stub(PreparedStatement.class, (p, method, args) -> switch (method.getName()) {
            case "setObject", "setString" -> parameters.put((Integer) args[0], args[1]);
            case "execute" -> {
                writes.add(new HashMap<>(parameters));
                bound.add((UUID) parameters.get(4));
                parameters.clear();
                yield true;
            }
            case "close" -> null;
            default -> throw new AssertionError(method);
        });
        var connection = stub(Connection.class, (p, method, args) -> {
            assertEquals("prepareStatement", method.getName());
            assertEquals("SELECT tt.append_audit_event(?,?,?,?,?)", args[0]);
            return statement;
        });
        var request = request();
        var identity = new AccessTokens.Identity(UUID.randomUUID(), UUID.randomUUID(), null, UUID.randomUUID(), null);
        for (var event : List.of(AuditTrail.Event.DOWNLOAD_SUCCEEDED, AuditTrail.Event.VERIFICATION_SUCCEEDED)) {
            AuditTrail.append(connection, identity, event, null, RequestCorrelation.current(request));
        }
        assertEquals(List.of(RequestCorrelation.current(request), RequestCorrelation.current(request)), bound);
        assertEquals(2, writes.size());
        assertEquals("DOWNLOAD_SUCCEEDED", writes.getFirst().get(3));
        assertEquals("VERIFICATION_SUCCEEDED", writes.getLast().get(3));
        for (var write : writes) {
            assertEquals(Set.of(1, 2, 3, 4, 5), write.keySet());
            assertEquals(identity.organization(), write.get(1));
            assertEquals(identity.subject(), write.get(2));
            assertNull(write.get(5));
        }
    }

    @Test void eventNamesAreClosedAndMatchTheSqlConstraint() {
        for (var event : AuditTrail.Event.values()) {
            assertTrue(event.name().matches("[A-Z][A-Z0-9_]{0,63}"));
        }
        for (String suffix : List.of("\r", "\n", "\r\n", "\t", "\u0085", "\u2028", "\u2029", "x".repeat(1000))) {
            assertThrows(IllegalArgumentException.class, () -> AuditTrail.Event.valueOf("ACCESS_DENIED" + suffix));
        }
    }

    @Test void distributionAuditVocabularyIsClosed() {
        var families = Set.of("DISTRIBUTION", "RECIPIENT", "DOWNLOAD", "COPY", "REGISTRY");
        var actual = java.util.Arrays.stream(AuditTrail.Event.values()).map(Enum::name)
                .filter(name -> families.contains(name.split("_", 2)[0]))
                .collect(java.util.stream.Collectors.toSet());
        assertEquals(Set.of("DISTRIBUTION_PREPARED", "DISTRIBUTION_VALIDATED", "DISTRIBUTION_FAILED",
                "DISTRIBUTION_REVOKED", "RECIPIENT_REGISTERED", "RECIPIENT_REVOKED", "DOWNLOAD_LINK_CREATED",
                "COPY_DOWNLOADED", "COPY_DOWNLOAD_REFUSED", "REGISTRY_CORRECTION",
                "DOWNLOAD_SUCCEEDED", "DOWNLOAD_FAILED"), actual);
        for (String family : families) {
            assertThrows(IllegalArgumentException.class, () -> AuditTrail.Event.valueOf(family + "_UNKNOWN"));
        }
    }

    @Test void missingContextFailsBeforeAnyJdbcCall() {
        var connection = stub(Connection.class, (p, method, args) -> { throw new AssertionError(method); });
        var id = UUID.randomUUID();
        var identity = new AccessTokens.Identity(id, id, null, id, null);
        var event = AuditTrail.Event.ACCESS_DENIED;
        assertThrows(NullPointerException.class, () -> AuditTrail.append(null, identity, event, null, id));
        assertThrows(NullPointerException.class, () -> AuditTrail.append(connection, null, event, null, id));
        assertThrows(NullPointerException.class, () -> AuditTrail.append(connection, identity, null, null, id));
        assertThrows(NullPointerException.class, () -> AuditTrail.append(connection, identity, event, null, null));
        for (var incomplete : List.of(new AccessTokens.Identity(null, id, null, id, null),
                new AccessTokens.Identity(id, id, null, null, null))) {
            assertThrows(NullPointerException.class, () -> AuditTrail.append(connection, incomplete, event, null, id));
        }
    }

    @Test void anonymousRejectionPreservesChallengeAndIgnoresExternalIds() {
        var headers = new HashMap<String, String>();
        var statuses = new ArrayList<Integer>();
        var committedHeaders = new ArrayList<Map<String, String>>();
        var response = stub(HttpServletResponse.class, (p, method, args) -> {
            switch (method.getName()) {
                case "setHeader" -> headers.put((String) args[0], (String) args[1]);
                case "getHeader" -> { return headers.get(args[0]); }
                case "getWriter" -> { return new java.io.PrintWriter(java.io.Writer.nullWriter()); }
                case "setContentType" -> headers.put("Content-Type",(String) args[0]);
                case "setStatus" -> statuses.add((Integer) args[0]);
                case "flushBuffer" -> committedHeaders.add(Map.copyOf(headers));
                default -> throw new AssertionError(method);
            }
            return null;
        });
        var protectedRoute = stub(HttpMessageContext.class, (p, method, args) -> {
            if (method.getName().equals("isProtected")) return true;
            throw new AssertionError(method);
        });
        var external = UUID.randomUUID().toString();
        var request = request("/api/copies/01234567-89ab-cdef-0123-456789abcdef/download",
                Map.of("X-Correlation-ID", external, "X-Request-ID", "x".repeat(8192),
                        "traceparent", "untrusted\r\nvalue", "X-Download-Token", "synthetic-link-token"));
        List<UUID> denials = new ArrayList<>();
        var auth = new AccountAuthentication() {
            @Override void auditAnonymousDenial(UUID correlation) { denials.add(correlation); }
        };
        assertEquals(AuthenticationStatus.SEND_FAILURE, auth.validateRequest(request, response, protectedRoute));
        var id = headers.get(RequestCorrelation.HEADER);
        assertEquals(RequestCorrelation.current(request).toString(), id);
        assertEquals(List.of(UUID.fromString(id)), denials);
        assertNotEquals(external, id);
        assertEquals(List.of(401), statuses);
        assertEquals(List.of(headers), committedHeaders);
        assertEquals("no-store", headers.get("Cache-Control"));
        assertEquals("Bearer realm=\"TupleTrace\"", headers.get("WWW-Authenticate"));
    }

    @Test void servletErrorDispatchPreservesTheServerCorrelationAndRejectsDirectRequests() throws Exception {
        var request = request(Map.of("X-Correlation-ID", UUID.randomUUID().toString()));
        var correlation = RequestCorrelation.current(request);
        var headers = new HashMap<String, String>();
        var statuses = new ArrayList<Integer>();
        var body = new java.io.StringWriter();
        var response = stub(HttpServletResponse.class, (p, method, args) -> {
            switch (method.getName()) {
                case "setHeader" -> headers.put((String) args[0], (String) args[1]);
                case "getWriter" -> { return new java.io.PrintWriter(body); }
                case "setContentType" -> headers.put("Content-Type", (String) args[0]);
                case "setStatus" -> statuses.add((Integer) args[0]);
                default -> throw new AssertionError(method);
            }
            return null;
        });
        var endpoint = new ServiceUnavailableError();
        var direct = new jakarta.servlet.http.HttpServletRequestWrapper(request) {
            @Override public jakarta.servlet.DispatcherType getDispatcherType() {
                return jakarta.servlet.DispatcherType.REQUEST;
            }
        };
        endpoint.service(direct, response);
        assertEquals(List.of(404), statuses);
        assertEquals("", body.toString());

        request.setAttribute(jakarta.servlet.RequestDispatcher.ERROR_STATUS_CODE, 503);
        var error = new jakarta.servlet.http.HttpServletRequestWrapper(request) {
            @Override public jakarta.servlet.DispatcherType getDispatcherType() {
                return jakarta.servlet.DispatcherType.ERROR;
            }
        };
        endpoint.service(error, response);
        assertEquals(List.of(404, 503), statuses);
        assertEquals("application/problem+json", headers.get("Content-Type"));
        assertEquals("no-store", headers.get("Cache-Control"));
        assertEquals(correlation.toString(), headers.get(RequestCorrelation.HEADER));
        assertEquals(ProblemResponses.body(503, correlation.toString()), body.toString());
    }

    @Test void legacyAuthorizationUsesTheCanonicalMappingToDenyDistributionAliases() {
        var encoded = stub(HttpServletRequest.class, (p, method, args) -> switch (method.getName()) {
            case "getRequestURI" -> "/api/%64istributions";
            case "getServletPath" -> "/api";
            case "getPathInfo" -> "/distributions";
            default -> throw new AssertionError(method);
        });
        assertFalse(AccountAuthentication.legacyRouteAllows(encoded));
    }

    @Test void organizationReadDeferralRequiresTheExactUuidGetAndMethodBinding() throws Exception {
        var path = "/api/organizations/" + UUID.randomUUID();
        assertTrue(OrganizationScopeFilter.isOrganizationRead("GET", path));
        for (String alias : List.of("/api/organizations", path + "/", path + "/child", path + ";alias",
                path.replace("/organizations", "/%6frganizations"), "/api/organizations/unknown")) {
            assertFalse(OrganizationScopeFilter.isOrganizationRead("GET", alias), alias);
        }
        for (String method : List.of("HEAD", "OPTIONS", "POST", "DELETE")) {
            assertFalse(OrganizationScopeFilter.isOrganizationRead(method, path), method);
        }
        var resourceMethod = OrganizationResource.class.getMethod("organization", UUID.class, HttpServletRequest.class);
        assertTrue(resourceMethod.isAnnotationPresent(OrganizationBound.class));
        assertTrue(OrganizationScopeFilter.class.isAnnotationPresent(OrganizationBound.class));
    }

    @Test void foreignAndUnknownOrganizationsTakePrecedenceOverScopePermissionAndMfa() {
        var user = UUID.randomUUID();
        var own = UUID.randomUUID();
        var member = organizationMember(user, own, Set.of(), null);
        for (var target : List.of(UUID.randomUUID(), UUID.randomUUID())) {
            var request = request("/api/organizations/" + target, Map.of());
            for (var token : List.of(new AccessTokens.Identity(user, user, null, own, null),
                    new AccessTokens.Identity(user, user, null, own, null, "profile"))) {
                assertEquals(OrganizationScopeFilter.Decision.NOT_FOUND,
                        OrganizationScopeFilter.decide(request, member, token, target.toString()));
            }
        }
    }

    @Test void ownOrganizationRequiresPermissionAndAuthenticMfaAfterScopeValidation() {
        var user = UUID.randomUUID();
        var own = UUID.randomUUID();
        var factor = UUID.randomUUID();
        var proof = new tn.supcom.tupletrace.security.TotpFactor.Proof(factor, java.time.Instant.now(), false);
        var legacy = new AccessTokens.Identity(user, user, null, own, proof);
        var scoped = new AccessTokens.Identity(user, user, null, own, proof, "organizations:read");
        var weak = new AccessTokens.Identity(user, user, null, own, null, "organizations:read");
        var wrongScope = new AccessTokens.Identity(user, user, null, own, proof, "profile");
        var ownRequest = request("/api/organizations/" + own, Map.of());
        var permitted = organizationMember(user, own, Set.of("perm:organizations:read"), factor);

        assertEquals(OrganizationScopeFilter.Decision.UNAUTHENTICATED,
                OrganizationScopeFilter.decide(ownRequest, permitted, null, own.toString()));
        assertEquals(OrganizationScopeFilter.Decision.FORBIDDEN, OrganizationScopeFilter.decide(
                ownRequest, organizationMember(user, own, Set.of(), factor), scoped, own.toString()));
        assertEquals(OrganizationScopeFilter.Decision.FORBIDDEN, OrganizationScopeFilter.decide(
                ownRequest, organizationMember(user, own, permitted.groups(), null), weak, own.toString()));
        assertEquals(OrganizationScopeFilter.Decision.ALLOW,
                OrganizationScopeFilter.decide(ownRequest, permitted, scoped, own.toString()));
        assertEquals(OrganizationScopeFilter.Decision.INSUFFICIENT_SCOPE,
                OrganizationScopeFilter.decide(ownRequest, permitted, legacy, own.toString()));
        assertEquals(OrganizationScopeFilter.Decision.INSUFFICIENT_SCOPE,
                OrganizationScopeFilter.decide(ownRequest, permitted, wrongScope, own.toString()));
    }

    private static AccountDirectory.Membership organizationMember(UUID user, UUID organization, Set<String> groups, UUID factor) {
        return new AccountDirectory.Membership(user, organization, "fixture", false, factor, factor != null, groups);
    }

    @Test void publicRequestKeepsOneIdFromAuthenticationToRest() {
        var request = request();
        var servletHeaders = new HashMap<String, String>();
        var servletResponse = stub(HttpServletResponse.class, (p, method, args) -> {
            if (!method.getName().equals("setHeader")) throw new AssertionError(method);
            servletHeaders.put((String) args[0], (String) args[1]);
            return null;
        });
        var publicRoute = stub(HttpMessageContext.class, (p, method, args) -> switch (method.getName()) {
            case "isProtected" -> false;
            case "doNothing" -> AuthenticationStatus.NOT_DONE;
            default -> throw new AssertionError(method);
        });
        assertEquals(AuthenticationStatus.NOT_DONE,
                new AccountAuthentication().validateRequest(request, servletResponse, publicRoute));

        var restHeaders = new MultivaluedHashMap<String, Object>();
        var restResponse = stub(ContainerResponseContext.class, (p, method, args) -> {
            if (method.getName().equals("getHeaders")) return restHeaders;
            throw new AssertionError(method);
        });
        var audit = new IamAudit();
        audit.request = new jakarta.servlet.http.HttpServletRequestWrapper(request);
        audit.filter(null, restResponse);
        String id = RequestCorrelation.current(request).toString();
        assertEquals(Map.of(RequestCorrelation.HEADER, id), servletHeaders);
        assertEquals(List.of(id), restHeaders.get(RequestCorrelation.HEADER));
    }

    @Test void responseFailureDoesNotLeakIntoNextRequest() {
        var audit = new IamAudit();
        audit.request = request();
        var broken = stub(ContainerResponseContext.class, (p, method, args) -> {
            throw new IllegalStateException("Response unavailable");
        });
        assertThrows(IllegalStateException.class, () -> audit.filter(null, broken));
        assertNotEquals(RequestCorrelation.current(audit.request), RequestCorrelation.current(request()));
    }

    @Test void replacingAnErrorDropsStaleMetadataAndKeepsProtocolHeaders() {
        var mapper = new ProblemResponses();
        mapper.request = request();
        var headers = new MultivaluedHashMap<String, Object>();
        var stale = Set.of("Content-Length", "Content-Encoding", "Content-Disposition", "Content-Language",
                "ETag", "Last-Modified", "Content-Digest");
        stale.forEach(name -> headers.putSingle(name, "obsolete"));
        headers.putSingle("Retry-After", "60");
        headers.putSingle("Vary", "Origin");
        var entity = new ArrayList<Object>();
        var response = stub(ContainerResponseContext.class, (proxy, method, args) -> switch (method.getName()) {
            case "getStatus" -> 429;
            case "getHeaders" -> headers;
            case "setEntity" -> {
                entity.add(args[0]);
                assertEquals(new jakarta.ws.rs.core.MediaType("application", "problem+json"), args[2]);
                yield null;
            }
            default -> throw new AssertionError(method);
        });
        mapper.filter(null, response);
        assertTrue(Collections.disjoint(stale, headers.keySet()));
        assertEquals("60", headers.getFirst("Retry-After"));
        assertEquals("Origin", headers.getFirst("Vary"));
        assertEquals("no-store", headers.getFirst("Cache-Control"));
        String id = RequestCorrelation.current(mapper.request).toString();
        assertEquals(id, headers.getFirst(RequestCorrelation.HEADER));
        assertEquals(List.of(ProblemResponses.body(429, id)), entity);
    }

    @Test void repeatedCorsFieldsCannotHideARejectedValue() {
        var duplicate = stub(HttpServletRequest.class, (proxy, method, args) ->
                Collections.enumeration(List.of("https://client.example.invalid", "https://other.invalid")));
        assertNull(OAuthCors.singleHeader(duplicate, "Origin"));
        assertFalse(OAuthCors.allowedHeaders("/api/auth/me", "GET",
                Collections.enumeration(List.of("Authorization", "X-Download-Token"))));
        assertTrue(OAuthCors.allowedHeaders("/api/auth/me", "GET",
                Collections.enumeration(List.of("Authorization", "Content-Type"))));
    }

    @Test void jsonMediaTypeAcceptsOnlyUnambiguousUtf8() {
        assertTrue(JsonMediaType.accepts("application/json"));
        assertTrue(JsonMediaType.accepts("Application/JSON ; charset=\"UTF-8\""));
        for (String suffix : List.of("; charset=utf-16", "; charset=utf-8; charset=utf-8", ";", "p")) {
            assertFalse(JsonMediaType.accepts("application/json" + suffix));
        }
    }

    @Test void unavailableDenialAuditReturnsACorrelatedProblem() {
        var req = request();
        var headers = new HashMap<String, String>();
        var body = new java.io.StringWriter();
        var response = stub(HttpServletResponse.class, (proxy, method, args) -> {
            switch (method.getName()) {
                case "setHeader" -> headers.put((String) args[0], (String) args[1]);
                case "getHeader" -> { return headers.get(args[0]); }
                case "getWriter" -> { return new java.io.PrintWriter(body); }
                case "setContentType" -> assertEquals("application/problem+json", args[0]);
                case "setStatus" -> assertEquals(503, args[0]);
                case "flushBuffer" -> { }
                default -> throw new AssertionError(method);
            }
            return null;
        });
        var auth = new AccountAuthentication() {
            @Override void auditAnonymousDenial(UUID correlation) throws java.sql.SQLException {
                throw new java.sql.SQLException("fixture-internal-detail");
            }
        };
        var context = stub(HttpMessageContext.class, (proxy, method, args) -> true);
        assertEquals(AuthenticationStatus.SEND_FAILURE, auth.validateRequest(req, response, context));
        assertEquals(ProblemResponses.body(503, RequestCorrelation.current(req).toString()), body.toString());
        assertEquals("no-store", headers.get("Cache-Control"));
        assertFalse(headers.containsKey("WWW-Authenticate"));
    }
}
