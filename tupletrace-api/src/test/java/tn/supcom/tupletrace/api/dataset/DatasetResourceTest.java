package tn.supcom.tupletrace.api.dataset;

import jakarta.annotation.security.DenyAll;
import jakarta.annotation.security.PermitAll;
import jakarta.annotation.security.RolesAllowed;
import jakarta.ejb.Stateless;
import jakarta.ejb.TransactionAttribute;
import jakarta.ejb.TransactionManagement;
import jakarta.ejb.TransactionManagementType;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import org.junit.jupiter.api.Test;
import tn.supcom.tupletrace.domain.dataset.Dataset;
import tn.supcom.tupletrace.domain.dataset.DatasetStatus;
import tn.supcom.tupletrace.domain.dataset.DatasetSummary;
import tn.supcom.tupletrace.security.AccessTokens;

import java.io.InputStream;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Contrat de la ressource, vérifié sur ses annotations et ses méthodes statiques (la ressource
 * elle-même ne s'exécute que dans WildFly). RestSecurityTest (Chaima) vérifie aussi @DenyAll.
 */
class DatasetResourceTest {

    @Test
    void eachRouteRequiresItsSpecificPermission() throws Exception {
        var type = DatasetResource.class;
        assertEquals("/datasets", type.getAnnotation(Path.class).value());
        assertNotNull(type.getAnnotation(DenyAll.class), "refus par défaut");
        var routes = Arrays.stream(type.getDeclaredMethods())
                .filter(m -> m.isAnnotationPresent(POST.class) || m.isAnnotationPresent(GET.class)
                        || m.isAnnotationPresent(jakarta.ws.rs.PUT.class) || m.isAnnotationPresent(jakarta.ws.rs.DELETE.class))
                .toList();
        assertEquals(4, routes.size(), "import, liste, détail, protection ; aucun téléchargement");
        for (var route : routes) {
            assertArrayEquals(new String[] {java.util.Map.of("list","perm:datasets:read","item","perm:datasets:read",
                    "protect","perm:datasets:protect","importDataset","perm:datasets:import").get(route.getName())}, route.getAnnotation(RolesAllowed.class).value(), route.getName());
            assertFalse(route.isAnnotationPresent(PermitAll.class), route.getName());
        }
        var request = jakarta.servlet.http.HttpServletRequest.class;
        var importRoute = type.getMethod("importDataset", request, String.class, InputStream.class);
        assertTrue(importRoute.isAnnotationPresent(POST.class));
        assertFalse(importRoute.isAnnotationPresent(Path.class), "l'organisation ne vient jamais de l'URL");
        assertTrue(type.getMethod("list", request).isAnnotationPresent(GET.class));
        var item = type.getMethod("item", request, String.class);
        assertEquals("{id}", item.getAnnotation(Path.class).value());
        assertTrue(item.isAnnotationPresent(GET.class));
        var protect = type.getMethod("protect", request, String.class, String.class, InputStream.class);
        assertEquals("{id}/protect", protect.getAnnotation(Path.class).value());
        assertTrue(protect.isAnnotationPresent(POST.class));
        assertNull(protect.getAnnotation(jakarta.ws.rs.Consumes.class),
                "corps facultatif : un POST vide sans Content-Type doit atteindre le service (404, pas 415)");
    }

    @Test
    void eachRouteRequiresItsOwnScope() {
        UUID id = UUID.randomUUID();
        var expires = Instant.now().plusSeconds(60);
        for (var scope : new String[] {"datasets:import", "datasets:read", "datasets:protect"}) {
            var who = new AccessTokens.Identity(id, id, expires, id, null, scope);
            assertEquals(scope.equals("datasets:import"), DatasetResource.mayImport(who));
            assertEquals(scope.equals("datasets:read"), DatasetResource.mayUse(who, DatasetResource.READ_SCOPE));
            assertEquals(scope.equals("datasets:protect"), DatasetResource.mayUse(who, DatasetResource.PROTECT_SCOPE));
        }
        assertFalse(DatasetResource.mayUse(new AccessTokens.Identity(id, id, expires, null, null, "datasets:read"),
                DatasetResource.READ_SCOPE));
        assertFalse(DatasetResource.mayUse(null, DatasetResource.PROTECT_SCOPE));
    }

    @Test
    void onlyCanonicalUuidsReachTheDatabase() {
        UUID id = UUID.randomUUID();
        assertEquals(id, DatasetResource.datasetId(id.toString()).orElseThrow());
        assertEquals(id, DatasetResource.datasetId(id.toString().toUpperCase()).orElseThrow());
        for (var invalid : new String[] {null, "", "123", "1-1-1-1-1", id + "x", " " + id, "../" + id}) {
            assertTrue(DatasetResource.datasetId(invalid).isEmpty(), invalid);
        }
    }

    @Test
    void readResponsesExposeNoInternalField() {
        var dataset = new Dataset(UUID.randomUUID(), UUID.randomUUID(), "mesures.csv", DatasetStatus.PROTECTED,
                UUID.randomUUID(), Instant.EPOCH);
        var quality = java.util.Map.<String, Object>of("tuples", 3, "minBefore", 1);
        var body = DatasetQueries.itemJson(new DatasetSummary(dataset, 2, 3), DatasetQueries.protectionJson(5, quality));
        assertEquals(List.of("id", "name", "version", "rows", "status", "protection"), List.copyOf(body.keySet()));
        String text = JsonText.write(body);
        for (var internal : new String[] {"storage", "ttseg", "sha", "key", "organization", dataset.organizationId().toString(),
                dataset.createdBy().toString(), "minBefore", "maxBefore", "minAfter", "maxAfter"}) {
            assertFalse(text.contains(internal), internal);
        }
        assertTrue(text.contains("\"protection\":{\"gamma\":5,\"quality\":{\"tuples\":3}}"), text);
        var notProtected = JsonText.write(DatasetQueries.itemJson(new DatasetSummary(dataset, 1, 3), null));
        assertTrue(notProtected.endsWith("\"protection\":null}"), notProtected);
    }

    @Test
    void noContainerTransactionWrapsTheHeavyWork() {
        var type = DatasetResource.class;
        assertNotNull(type.getAnnotation(Stateless.class), "EJB : le conteneur applique @RolesAllowed");
        assertEquals(TransactionManagementType.BEAN, type.getAnnotation(TransactionManagement.class).value());
        assertNull(type.getAnnotation(TransactionAttribute.class));
    }

    @Test
    void requiresTheImportScopeAndAnOrganization() {
        UUID id = UUID.randomUUID();
        var expires = Instant.now().plusSeconds(60);
        assertTrue(DatasetResource.mayImport(new AccessTokens.Identity(id, id, expires, id, null, "datasets:import")));
        assertFalse(DatasetResource.mayImport(null));
        for (var scope : new String[] {null, "datasets:read", "profile", "datasets:import datasets:read"}) {
            assertFalse(DatasetResource.mayImport(new AccessTokens.Identity(id, id, expires, id, null, scope)), scope);
        }
        assertFalse(DatasetResource.mayImport(new AccessTokens.Identity(id, id, expires, null, null, "datasets:import")));
    }

    @Test
    void answersTheShapeExpectedByTheFrontend() {
        var dataset = new Dataset(UUID.randomUUID(), UUID.randomUUID(), "mesures.csv", DatasetStatus.IMPORTED,
                UUID.randomUUID(), Instant.EPOCH);
        var json = DatasetResource.json(new DatasetSummary(dataset, 1, 3));
        assertEquals(List.of("id", "name", "version", "rows", "status"), List.copyOf(json.keySet()));
        assertEquals(dataset.id().toString(), json.get("id"));
        assertEquals("mesures.csv", json.get("name"));
        assertEquals(1, json.get("version"));
        assertEquals(3L, json.get("rows"));
        assertEquals("IMPORTED", json.get("status"));
        assertFalse(json.containsKey("organizationId"), "l'organisation n'est pas renvoyée");
    }
}
