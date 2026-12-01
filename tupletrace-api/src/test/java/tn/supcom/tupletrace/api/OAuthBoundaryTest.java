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
        assertTrue(AccountAuthentication.datasetRoleAllows(path,java.util.Set.of("PROPRIETAIRE")));
        assertFalse(AccountAuthentication.datasetRoleAllows(path,java.util.Set.of("AUDITEUR","ADMINISTRATEUR")));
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
        assertFalse(AccountAuthentication.datasetRoleAllows(path,java.util.Set.of("ADMINISTRATEUR")));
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
}
