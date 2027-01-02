package tn.supcom.tupletrace.api;

import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.Test;
import tn.supcom.tupletrace.security.oauth.*;
import java.util.*;
import static org.junit.jupiter.api.Assertions.*;

class OAuthBoundaryTest {
    @Test void csrfDependsOnBindingInteractionAndPhase() throws Exception {
        var h = new OAuthStore.Interaction(UUID.randomUUID(), OAuthSecret.generate());
        var csrf = OAuthServlet.csrf(h, "PENDING");
        assertEquals(csrf, OAuthServlet.csrf(h, "PENDING"));
        assertNotEquals(csrf, OAuthServlet.csrf(h, "AUTHENTICATED"));
        assertNotEquals(csrf, OAuthServlet.csrf(new OAuthStore.Interaction(h.id(), OAuthSecret.generate()),"PENDING"));
        assertNotEquals(csrf, OAuthServlet.csrf(new OAuthStore.Interaction(UUID.randomUUID(), h.binding()),"PENDING"));
    }

    @Test void acceptsOnlyOneWellFormedHostCookie() {
        var id = UUID.randomUUID();
        var binding = OAuthSecret.generate();
        var cookie = new Cookie("__Host-tt-oauth", id+"."+binding.value());
        var h = OAuthServlet.handle(new Cookie[]{cookie});
        assertEquals(id,h.id());
        assertTrue(binding.value().equals(h.binding().value()));
        assertThrows(RuntimeException.class, () -> OAuthServlet.handle(null));
        assertThrows(RuntimeException.class, () -> OAuthServlet.handle(new Cookie[]{cookie,cookie}));
        assertThrows(RuntimeException.class, () -> OAuthServlet.handle(new Cookie[]{new Cookie("__Host-tt-oauth","x")}));
    }

    @Test void legacyNeedsServerProfileAndLoopbackAtBothEnds() throws Exception {
        assertFalse(LoginResource.legacyEnabled(null,"127.0.0.1","127.0.0.1"));
        assertFalse(LoginResource.legacyEnabled("production","127.0.0.1","127.0.0.1"));
        assertFalse(LoginResource.legacyEnabled("isolated-development","192.0.2.1","127.0.0.1"));
        assertFalse(LoginResource.legacyEnabled("isolated-development","127.0.0.1","192.0.2.1"));
        assertTrue(LoginResource.legacyEnabled("isolated-development","::1","::1"));
    }

    @Test void datasetImportRequiresExactMethodPathScopeAndOwner() {
        String path = "/api/datasets";
        assertTrue(AccountAuthentication.scopeAllows("datasets:import","POST",path));
        for (String method : java.util.List.of("GET","PUT","PATCH","DELETE","HEAD"))
            assertFalse(AccountAuthentication.scopeAllows("datasets:import",method,path));
        for (String suffix : java.util.List.of("/","/import","/123",";x","/../datasets"))
            assertFalse(AccountAuthentication.scopeAllows("datasets:import","POST",path+suffix));
        assertFalse(AccountAuthentication.scopeAllows("datasets:import","GET",path));
        assertFalse(AccountAuthentication.scopeAllows("datasets:read","GET",path+"/123"));
        assertFalse(AccountAuthentication.scopeAllows("datasets:read","POST",path));
        assertFalse(AccountAuthentication.scopeAllows(null,"POST",path));
        assertTrue(AuthorizationService.hasPermission(java.util.Set.of("perm:datasets:import"),"datasets:import"));
        assertFalse(AuthorizationService.hasPermission(java.util.Set.of("AUDITEUR","ADMINISTRATEUR"),"datasets:import"));
    }

    @Test void datasetDetailAndProtectionRequireExactUuidPathAndScope() {
        String path="/api/datasets/1448ed0e-164c-4f07-a125-7dd32400e409";
        assertTrue(AccountAuthentication.scopeAllows("datasets:read","GET","/api/datasets"));
        assertTrue(AccountAuthentication.scopeAllows("datasets:read","GET",path));
        assertTrue(AccountAuthentication.scopeAllows("datasets:protect","POST",path+"/protect"));
        assertFalse(AccountAuthentication.scopeAllows("datasets:protect","GET",path+"/protect"));
        assertFalse(AccountAuthentication.scopeAllows("datasets:protect","POST",path+"/protect/"));
        assertFalse(AccountAuthentication.scopeAllows("datasets:read","GET",path+";x"));
        assertFalse(AccountAuthentication.scopeAllows(null,"GET",path));
        assertFalse(AuthorizationService.hasPermission(java.util.Set.of("ADMINISTRATEUR"),"datasets:import"));
    }

    @Test void scopeLimitsTheResourceServerBeforeRoleChecks() {
        assertTrue(AccountAuthentication.scopeAllows("audit:read","GET","/api/audit"));
        assertFalse(AccountAuthentication.scopeAllows("profile","GET","/api/audit"));
        assertFalse(AccountAuthentication.scopeAllows(null,"GET","/api/audit"));
        assertFalse(AccountAuthentication.scopeAllows("audit:read","GET","/api/auth/me"));
        assertTrue(AccountAuthentication.scopeAllows("profile","GET","/api/auth/me"));
        assertFalse(AccountAuthentication.scopeAllows("","GET","/api/auth/me"));
        assertTrue(AccountAuthentication.scopeAllows("","POST","/api/auth/logout"));
        assertFalse(AccountAuthentication.scopeAllows("","POST","/api/auth/factor/revoke"));
        assertFalse(AccountAuthentication.scopeAllows("profile","POST","/api/auth/factor/revoke"));
        assertTrue(AccountAuthentication.scopeAllows("mfa:revoke","POST","/api/auth/factor/revoke"));
        assertFalse(AccountAuthentication.scopeAllows("mfa:revoke","GET","/api/auth/me"));
        assertFalse(AccountAuthentication.scopeAllows("profile","GET","/api/private"));
        assertFalse(AccountAuthentication.scopeAllows("profile","GET","/api/auth/me/../private"));
    }

    @Test void preservesDuplicatesAndRejectsMalformedEncoding() {
        assertEquals(List.of("é","a+b c"), OAuthServlet.parse("state=%C3%A9&state=a%2Bb+c").get("state"));
        for (String bad : List.of("x=%","x=%GG","x=%C3%28","x=%FF","x=é"))
            assertThrows(RuntimeException.class, () -> OAuthServlet.parse(bad));
    }

    @Test void distributionScopesAndCorsMatchOnlyExactRoutes() {
        var id = "01234567-89ab-cdef-0123-456789abcdef";
        var validate = "/api/distributions/" + id + "/validate";
        var download = "/api/copies/" + id + "/download";
        for (var route : new String[][] {
                {"GET", "/api/recipients", "recipients:manage"},
                {"GET", "/api/recipients/" + id, "recipients:manage"},
                {"POST", "/api/recipients/" + id + "/revoke", "recipients:manage"},
                {"POST", "/api/distributions/" + id + "/cancel", "distributions:prepare"},
                {"POST", "/api/distributions/" + id + "/cancel", "distributions:validate"},
                {"POST", "/api/recipients", "recipients:manage"},
                {"POST", "/api/distributions", "distributions:prepare"},
                {"GET", "/api/distributions", "distributions:prepare"},
                {"GET", "/api/distributions", "distributions:validate"},
                {"GET", "/api/distributions/" + id, "distributions:prepare"},
                {"GET", "/api/distributions/" + id, "distributions:validate"},
                {"POST", validate, "distributions:validate"},
                {"POST", "/api/distributions/" + id + "/revoke", "distributions:validate"},
                {"GET", "/api/copies", "copies:download"},
                {"POST", "/api/copies/" + id + "/links", "copies:download"},
                {"GET", download, "copies:download"}
        }) {
            assertTrue(AccountAuthentication.scopeAllows(route[2], route[0], route[1]));
            assertTrue(OAuthCors.allowsMethod(route[1], route[0]));
            assertFalse(AccountAuthentication.scopeAllows(null, route[0], route[1]));
            assertFalse(AccountAuthentication.scopeAllows("profile", route[0], route[1]));
            assertFalse(AccountAuthentication.scopeAllows("profile " + route[2], route[0], route[1]));
        }
        for (var route : new String[][] {
                {"PUT", "/api/recipients"}, {"DELETE", "/api/recipients/" + id},
                {"POST", "/api/recipients/" + id}, {"GET", "/api/recipients/"},
                {"GET", validate}, {"POST", validate + "/"}, {"POST", validate.replace(id, "123")},
                {"GET", "/api/distributions/" + id + "/cancel"}, {"POST", "/api/recipients/no-id/revoke"},
                {"GET", "/api/recipients/" + id + "/revoke"}, {"POST", "/api/recipients/" + id + "/cancel"}, {"DELETE", "/api/distributions/" + id},
                {"POST", "/api/distributions;ignored"}, {"GET", download + ";ignored"},
                {"HEAD", download}, {"POST", download}, {"GET", "/api/copies/" + id + "/links"},
                {"GET", "/api/copies/mine"}, {"POST", "/api/copies"}
        }) {
            assertFalse(OAuthCors.allowsMethod(route[1], route[0]));
            for (var scope : new String[] {null, "recipients:manage", "distributions:prepare",
                    "distributions:validate", "copies:download"}) {
                assertFalse(AccountAuthentication.scopeAllows(scope, route[0], route[1]));
            }
        }
        assertFalse(AccountAuthentication.scopeAllows("distributions:validate", "POST", "/api/distributions"));
        assertFalse(AccountAuthentication.scopeAllows("distributions:prepare", "POST", validate));
        assertFalse(AccountAuthentication.scopeAllows("distributions:prepare", "POST", "/api/distributions/" + id + "/revoke"));
        assertTrue(OAuthCors.allowsHeader(download, "GET", "x-download-token"));
        assertFalse(OAuthCors.allowsHeader(download, "POST", "X-Download-Token"));
        assertFalse(OAuthCors.allowsHeader(validate, "POST", "X-Download-Token"));
        assertFalse(OAuthCors.allowsHeader(download, "GET", "X-Unregistered-Header"));
    }

    @Test void distributionOperationsRequireTheAssignedRoleAndRecentTotpForValidation() {
        var now = java.time.Instant.parse("2026-01-01T12:00:00Z");
        var factor = java.util.UUID.randomUUID();
        var recent = new tn.supcom.tupletrace.security.TotpFactor.Proof(factor, now.minusSeconds(300), false);
        var stale = new tn.supcom.tupletrace.security.TotpFactor.Proof(factor, now.minusSeconds(301), false);
        var future = new tn.supcom.tupletrace.security.TotpFactor.Proof(factor, now.plusSeconds(1), false);
        var recovered = new tn.supcom.tupletrace.security.TotpFactor.Proof(factor, now, true);
        var owner = java.util.Set.of("PROPRIETAIRE", "perm:distributions:validate");
        var manager = java.util.Set.of("GESTIONNAIRE", "perm:recipients:manage", "perm:distributions:prepare");
        var recipient = java.util.Set.of("perm:copies:download");
        var id = "01234567-89ab-cdef-0123-456789abcdef";
        var validation = "/api/distributions/" + id + "/validate";
        var authenticated = identity(recent);
        assertTrue(authenticated.hasRecentTotp(now));
        assertTrue(identity(new tn.supcom.tupletrace.security.TotpFactor.Proof(factor, now, false)).hasRecentTotp(now));
        assertFalse(identity(null).hasRecentTotp(now));
        assertFalse(identity(stale).hasRecentTotp(now));
        assertFalse(identity(future).hasRecentTotp(now));
        assertFalse(identity(recovered).hasRecentTotp(now));
        assertTrue(DistributionAccess.RECIPIENTS.hasPermission(manager));
        assertFalse(DistributionAccess.RECIPIENTS.hasPermission(owner));
        assertFalse(DistributionAccess.RECIPIENTS.hasPermission(recipient));
        assertTrue(DistributionAccess.PREPARE.hasPermission(manager));
        assertFalse(DistributionAccess.PREPARE.hasPermission(owner));
        assertTrue(DistributionAccess.VALIDATE.permits(owner, authenticated, validation, now));
        assertTrue(DistributionAccess.VALIDATE.permits(owner, identity(stale), "/api/distributions", now));
        assertFalse(DistributionAccess.VALIDATE.permits(manager, authenticated, validation, now));
        assertFalse(DistributionAccess.VALIDATE.permits(owner, identity(null), validation, now));
        assertFalse(DistributionAccess.VALIDATE.permits(owner, identity(stale), validation, now));
        var revocation = "/api/distributions/" + id + "/revoke";
        assertFalse(DistributionAccess.VALIDATE.permits(owner, identity(stale), revocation, now));
        assertTrue(DistributionAccess.VALIDATE.permits(owner, authenticated, revocation, now));
        assertFalse(DistributionAccess.VALIDATE.permits(owner, identity(future), validation, now));
        assertFalse(DistributionAccess.VALIDATE.permits(owner, identity(recovered), validation, now));
        var cancel = "/api/distributions/" + id + "/cancel";
        assertTrue(DistributionAccess.PREPARE.permits(manager, identity(null), cancel, now));
        assertTrue(DistributionAccess.VALIDATE.permits(owner, identity(stale), cancel, now));
        assertFalse(DistributionAccess.PREPARE.permits(Set.of("PROPRIETAIRE", "perm:distributions:prepare"), authenticated, cancel, now));
        assertFalse(DistributionAccess.RECIPIENTS.permits(Set.of("perm:recipients:manage"), authenticated, "/api/recipients/" + id, now));
        assertTrue(DistributionAccess.DOWNLOAD.hasPermission(recipient));
        assertFalse(DistributionAccess.DOWNLOAD.hasPermission(owner));
        for (var operation : DistributionAccess.values()) {
            assertFalse(operation.hasPermission(java.util.Set.of()));
            assertFalse(operation.hasPermission(java.util.Set.of("ADMINISTRATEUR", "AUDITEUR", "ENQUETEUR")));
        }
    }

    @Test void investigationRequiresExactScopeRoleAndCurrentPermissionWithoutAdditionalMfa() {
        var user = UUID.randomUUID();
        var org = UUID.randomUUID();
        var now = java.time.Instant.now();
        var path = "/api/investigations/" + UUID.randomUUID();
        var scope = OAuthScopes.INVESTIGATIONS_RUN;
        var token = new tn.supcom.tupletrace.security.AccessTokens.Identity(user, UUID.randomUUID(),
                now.plusSeconds(60), org, null, scope);
        var granted = new AccountDirectory.Membership(user, org, "fixture", false, null, false,
                Set.of("ENQUETEUR", "perm:" + scope));
        assertTrue(AuthorizationService.allows(token, granted, "POST", path, now));
        assertTrue(OAuthCors.allowsMethod(path, "POST"));
        assertFalse(OAuthCors.allowsMethod(path, "GET"));
        assertFalse(OAuthCors.allowsMethod(path + "/extra", "POST"));
        assertFalse(AccountAuthentication.scopeAllows(null, "POST", path));
        assertFalse(AccountAuthentication.scopeAllows("profile", "POST", path));
        assertFalse(AccountAuthentication.scopeAllows(scope, "POST", path + "/extra"));
        for (var groups : List.of(Set.of("ENQUETEUR"), Set.of("AUDITEUR", "perm:" + scope))) {
            var refused = new AccountDirectory.Membership(user, org, "fixture", false, null, false, groups);
            assertFalse(AuthorizationService.allows(token, refused, "POST", path, now));
        }
        var foreign = new AccountDirectory.Membership(user, UUID.randomUUID(), "fixture", false, null, false,
                granted.groups());
        assertFalse(AuthorizationService.allows(token, foreign, "POST", path, now));
    }

    @Test void cancellationNeedsItsRoleAndPermissionButNoAdditionalFactor() {
        var user = java.util.UUID.randomUUID();
        var org = java.util.UUID.randomUUID();
        var now = java.time.Instant.now();
        var path = "/api/distributions/" + java.util.UUID.randomUUID();
        for (var pair : new String[][] {{"PROPRIETAIRE", "distributions:validate"}, {"GESTIONNAIRE", "distributions:prepare"}}) {
            var token = new tn.supcom.tupletrace.security.AccessTokens.Identity(user, java.util.UUID.randomUUID(),
                    now.plusSeconds(60), org, null, pair[1]);
            var member = new AccountDirectory.Membership(user, org, "fixture", false, null, false,
                    Set.of(pair[0], "perm:" + pair[1]));
            assertTrue(AuthorizationService.allows(token, member, "POST", path + "/cancel", now));
            assertFalse(AuthorizationService.allows(token, member, "POST", path + "/validate", now));
            assertFalse(AuthorizationService.allows(token, member, "POST", path + "/revoke", now));
        }
    }

    @Test void permissionRequiresMatchingSubjectOrganizationScopeAndFactor() {
        var user = java.util.UUID.randomUUID();
        var org = java.util.UUID.randomUUID();
        var now = java.time.Instant.now();
        var proof = new tn.supcom.tupletrace.security.TotpFactor.Proof(java.util.UUID.randomUUID(), now, false);
        var token = new tn.supcom.tupletrace.security.AccessTokens.Identity(user, java.util.UUID.randomUUID(),
                now.plusSeconds(60), org, proof, "datasets:read");
        var member = new AccountDirectory.Membership(user, org, "fixture", false, proof.factor(), true,
                Set.of("perm:datasets:read"));
        assertTrue(AuthorizationService.allows(token, member, "GET", "/api/datasets", now));
        assertFalse(AuthorizationService.allows(token, member, "POST", "/api/datasets", now));
        assertFalse(AuthorizationService.allows(token, null, "GET", "/api/datasets", now));
        assertFalse(AuthorizationService.allows(token, new AccountDirectory.Membership(user,
                java.util.UUID.randomUUID(), "fixture", false, proof.factor(), true, member.groups()),
                "GET", "/api/datasets", now));
        assertFalse(AuthorizationService.allows(token, new AccountDirectory.Membership(user, org,
                "fixture", true, proof.factor(), true, Set.of("PROPRIETAIRE")), "GET", "/api/datasets", now));
        var weak = new tn.supcom.tupletrace.security.AccessTokens.Identity(user, token.tokenId(),
                token.expiresAt(), org, null, token.oauthScope());
        assertFalse(AuthorizationService.allows(weak, member, "GET", "/api/datasets", now));
    }

    private static tn.supcom.tupletrace.security.AccessTokens.Identity identity(
            tn.supcom.tupletrace.security.TotpFactor.Proof proof) {
        return new tn.supcom.tupletrace.security.AccessTokens.Identity(null, null, null, null, proof);
    }

    @Test void preflightMatchesOnlyPublishedMethodsAndPaths() {
        String item = "/api/datasets/1448ed0e-164c-4f07-a125-7dd32400e409";
        assertTrue(OAuthCors.allowsMethod("/api/datasets", "GET"));
        assertTrue(OAuthCors.allowsMethod("/api/datasets", "POST"));
        assertTrue(OAuthCors.allowsMethod(item, "GET"));
        assertTrue(OAuthCors.allowsMethod(item + "/protect", "POST"));
        assertTrue(OAuthCors.allowsMethod("/api/iam/access/request-reset", "POST"));
        assertTrue(OAuthCors.allowsMethod("/api/iam/admin/invite", "POST"));
        assertFalse(OAuthCors.allowsMethod(item + "/protect", "GET"));
        assertFalse(OAuthCors.allowsMethod(item + "/protect/", "POST"));
        assertFalse(OAuthCors.allowsMethod("/api/datasets/foo", "GET"));
        assertFalse(OAuthCors.allowsMethod("/api/datasets", null));
        assertFalse(OAuthCors.allowsMethod("/api/iam/access/nope", "POST"));
        assertFalse(OAuthCors.allowsMethod("/api/iam/admin/invite", "GET"));
    }

    @Test void corsUsesRegisteredHttpsOrigins() {
        var registry = new PublicClientRegistry(Map.of("app",Set.of("https://app.invalid:8443/callback")));
        assertTrue(registry.acceptsOrigin("https://app.invalid:8443"));
        for (String origin : List.of("null","https://app.invalid","http://app.invalid:8443","https://app.invalid.evil:8443"))
            assertFalse(registry.acceptsOrigin(origin));
    }

    @Test
    void localTokensAndUnknownScopesHaveNoFallbackRoute() {
        assertTrue(AccountAuthentication.scopeAllows(null, "GET", "/api/private"));
        assertTrue(AccountAuthentication.scopeAllows(null, "POST", "/api/auth/logout"));
        assertFalse(AccountAuthentication.scopeAllows(null, "POST", "/api/private"));
        assertFalse(AccountAuthentication.scopeAllows(null, "GET", "/api/unknown"));
        assertFalse(AccountAuthentication.scopeAllows(null, "GET", "/api/auth/me/extra"));
        assertFalse(AccountAuthentication.scopeAllows("unknown", "POST", "/api/auth/logout"));
    }

    @Test
    void administrativePermissionAloneDoesNotConferTheStatutoryRole() {
        var user = UUID.randomUUID();
        var org = UUID.randomUUID();
        var now = java.time.Instant.now();
        var proof = new tn.supcom.tupletrace.security.TotpFactor.Proof(UUID.randomUUID(), now, false);
        var token = new tn.supcom.tupletrace.security.AccessTokens.Identity(user, UUID.randomUUID(),
                now.plusSeconds(600), org, proof, "iam:admin");
        for (var groups : Set.of(Set.of("perm:iam:admin"), Set.of("ADMINISTRATEUR"),
                Set.of("ADMINISTRATEUR", "perm:iam:admin"))) {
            var member = new AccountDirectory.Membership(user, org, "fixture", true, proof.factor(), true, groups);
            String path = "/api/iam/admin/grant";
            assertEquals(groups.size() == 2, AuthorizationService.allows(token, member, "POST", path, now));
            assertFalse(AuthorizationService.allows(token, member, "POST", path, now.plusSeconds(301)));
        }
    }
}
