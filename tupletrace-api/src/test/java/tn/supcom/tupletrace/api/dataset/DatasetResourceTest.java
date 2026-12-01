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
    void onlyAnOwnerCanCallTheSinglePostRoute() throws Exception {
        var type = DatasetResource.class;
        assertEquals("/datasets", type.getAnnotation(Path.class).value());
        assertNotNull(type.getAnnotation(DenyAll.class), "refus par défaut");
        var routes = Arrays.stream(type.getDeclaredMethods())
                .filter(m -> m.isAnnotationPresent(POST.class) || m.isAnnotationPresent(GET.class)).toList();
        assertEquals(1, routes.size(), "GET /api/datasets n'est pas ouvert dans ce lot");
        var method = type.getMethod("importDataset", jakarta.servlet.http.HttpServletRequest.class,
                String.class, InputStream.class);
        assertTrue(method.isAnnotationPresent(POST.class));
        assertArrayEquals(new String[] {"PROPRIETAIRE"}, method.getAnnotation(RolesAllowed.class).value());
        assertFalse(method.isAnnotationPresent(PermitAll.class));
        assertFalse(method.isAnnotationPresent(Path.class), "pas de sous-route : l'organisation ne vient pas de l'URL");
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
