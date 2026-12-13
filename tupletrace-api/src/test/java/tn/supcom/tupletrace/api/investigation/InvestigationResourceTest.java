package tn.supcom.tupletrace.api.investigation;

import jakarta.annotation.security.DenyAll;
import jakarta.annotation.security.PermitAll;
import jakarta.annotation.security.RolesAllowed;
import jakarta.ejb.Stateless;
import jakarta.ejb.TransactionManagement;
import jakarta.ejb.TransactionManagementType;
import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.DELETE;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.PATCH;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.PUT;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.MediaType;
import org.junit.jupiter.api.Test;
import tn.supcom.tupletrace.security.AccessTokens;

import java.lang.reflect.Method;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

/** Contrat de la ressource d'enquête : route, rôle, scope, identifiants et refus (sans WildFly). */
class InvestigationResourceTest {

    private static List<Method> routes() {
        return Arrays.stream(InvestigationResource.class.getDeclaredMethods())
                .filter(m -> m.isAnnotationPresent(GET.class) || m.isAnnotationPresent(POST.class)
                        || m.isAnnotationPresent(PUT.class) || m.isAnnotationPresent(PATCH.class)
                        || m.isAnnotationPresent(DELETE.class))
                .toList();
    }

    private static AccessTokens.Identity who(String scope) {
        return new AccessTokens.Identity(UUID.randomUUID(), UUID.randomUUID(), Instant.now().plusSeconds(300),
                UUID.randomUUID(), null, scope);
    }

    @Test
    void oneRouteForAnInvestigatorClosedByDefault() {
        var type = InvestigationResource.class;
        assertEquals("/investigations", type.getAnnotation(Path.class).value());
        assertNotNull(type.getAnnotation(DenyAll.class));
        assertNotNull(type.getAnnotation(Stateless.class));
        assertEquals(TransactionManagementType.BEAN, type.getAnnotation(TransactionManagement.class).value());
        var routes = routes();
        assertEquals(1, routes.size(), "une seule route, aucune lecture ni suppression");
        var route = routes.getFirst();
        assertTrue(route.isAnnotationPresent(POST.class));
        assertEquals("{datasetId}", route.getAnnotation(Path.class).value());
        assertArrayEquals(new String[] {"ENQUETEUR"}, route.getAnnotation(RolesAllowed.class).value());
        assertFalse(route.isAnnotationPresent(PermitAll.class));
        assertNull(route.getAnnotation(Consumes.class), "le type du corps (text/csv) est contrôlé par le service");
        assertArrayEquals(new String[] {MediaType.APPLICATION_JSON}, route.getAnnotation(Produces.class).value());
    }

    @Test
    void onlyTheInvestigationScopeIsAccepted() {
        assertTrue(InvestigationResource.mayUse(who("investigations:run")));
        for (var scope : new String[] {null, "datasets:read", "distributions:validate", "investigations:run profile"}) {
            assertFalse(InvestigationResource.mayUse(who(scope)), String.valueOf(scope));
        }
        assertFalse(InvestigationResource.mayUse(null));
        assertFalse(InvestigationResource.mayUse(new AccessTokens.Identity(UUID.randomUUID(), UUID.randomUUID(),
                Instant.now().plusSeconds(300), null, null, "investigations:run")), "sans organisation");
    }

    @Test
    void datasetIdentifiersMustBeCanonicalUuids() {
        var id = UUID.randomUUID();
        assertEquals(id, InvestigationResource.canonicalUuid(id.toString()).orElseThrow());
        assertEquals(id, InvestigationResource.canonicalUuid(id.toString().toUpperCase()).orElseThrow());
        for (var invalid : new String[] {null, "", "1", id.toString().replace("-", ""), "{" + id + "}",
                id + "x", "1-1-1-1-1"}) {
            assertTrue(InvestigationResource.canonicalUuid(invalid).isEmpty(), String.valueOf(invalid));
        }
    }

    /** Le jeton revérifié à la remise est celui de l'en-tête Bearer déjà admis par l'IAM. */
    @Test
    void theBearerTokenIsReadFromTheAuthorizationHeader() {
        assertEquals("abc.def", InvestigationResource.bearer("Bearer abc.def").orElseThrow());
        assertEquals("abc.def", InvestigationResource.bearer("bearer abc.def").orElseThrow());
        for (var header : new String[] {null, "", "Bearer ", "Basic abc", "Bearerabc"}) {
            assertTrue(InvestigationResource.bearer(header).isEmpty(), String.valueOf(header));
        }
    }

    /** Rôle statutaire ET permission dynamique, comme pour les distributions (RBAC V18 à V20). */
    @Test
    void theRouteAlsoRequiresTheDynamicPermission() {
        assertEquals("perm:investigations:run", InvestigationResource.PERMISSION);
        assertEquals(InvestigationResource.SCOPE, InvestigationResource.PERMISSION.substring("perm:".length()));
    }
}
