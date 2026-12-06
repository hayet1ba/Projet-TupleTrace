package tn.supcom.tupletrace.api.distribution;

import jakarta.annotation.security.DenyAll;
import jakarta.annotation.security.PermitAll;
import jakarta.annotation.security.RolesAllowed;
import jakarta.ejb.Stateless;
import jakarta.ejb.TransactionManagement;
import jakarta.ejb.TransactionManagementType;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.DELETE;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.PATCH;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.PUT;
import jakarta.ws.rs.Path;
import org.junit.jupiter.api.Test;
import tn.supcom.tupletrace.api.dataset.JsonText;
import tn.supcom.tupletrace.domain.distribution.Distribution;
import tn.supcom.tupletrace.domain.distribution.DistributionState;
import tn.supcom.tupletrace.domain.distribution.PlannedRecipient;
import tn.supcom.tupletrace.domain.distribution.Recipient;
import tn.supcom.tupletrace.domain.distribution.RecipientStatus;
import tn.supcom.tupletrace.security.AccessTokens;

import java.io.InputStream;
import java.lang.reflect.Method;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.*;

/** Contrat des ressources : routes, rôles, scopes et forme des réponses (sans WildFly). */
class DistributionResourcesTest {

    private static Map<String, Method> routes(Class<?> type) {
        return Arrays.stream(type.getDeclaredMethods())
                .filter(m -> m.isAnnotationPresent(GET.class) || m.isAnnotationPresent(POST.class)
                        || m.isAnnotationPresent(PUT.class) || m.isAnnotationPresent(PATCH.class)
                        || m.isAnnotationPresent(DELETE.class))
                .collect(Collectors.toMap(m -> (m.isAnnotationPresent(GET.class) ? "GET " : "POST ")
                        + (m.isAnnotationPresent(Path.class) ? m.getAnnotation(Path.class).value() : ""), m -> m));
    }

    private static Set<String> roles(Method method) {
        return Set.of(method.getAnnotation(RolesAllowed.class).value());
    }

    @Test
    void recipientsAreManagedByAGestionnaireWithoutUpdateNorDelete() {
        var type = RecipientResource.class;
        assertEquals("/recipients", type.getAnnotation(Path.class).value());
        assertNotNull(type.getAnnotation(DenyAll.class));
        assertNotNull(type.getAnnotation(Stateless.class));
        assertEquals(TransactionManagementType.BEAN, type.getAnnotation(TransactionManagement.class).value());
        var routes = routes(type);
        assertEquals(Set.of("POST ", "GET ", "GET {id}", "POST {id}/revoke"), routes.keySet(), "PATCH retiré du lot, aucun DELETE");
        for (var method : routes.values()) {
            assertEquals(Set.of("GESTIONNAIRE"), roles(method), method.getName());
            assertFalse(method.isAnnotationPresent(PermitAll.class));
            assertNull(method.getAnnotation(Consumes.class), "le type du corps est contrôlé par le service");
        }
    }

    @Test
    void distributionsArePreparedByAGestionnaireAndReadByBothRoles() {
        var type = DistributionResource.class;
        assertEquals("/distributions", type.getAnnotation(Path.class).value());
        assertNotNull(type.getAnnotation(DenyAll.class));
        var routes = routes(type);
        assertEquals(Set.of("POST ", "GET ", "GET {id}", "POST {id}/cancel", "POST {id}/validate", "POST {id}/revoke"),
                routes.keySet());
        assertEquals(Set.of("GESTIONNAIRE"), roles(routes.get("POST ")));
        assertEquals(Set.of("GESTIONNAIRE", "PROPRIETAIRE"), roles(routes.get("POST {id}/cancel")));
        assertEquals(Set.of("PROPRIETAIRE"), roles(routes.get("POST {id}/validate")));
        assertEquals(Set.of("PROPRIETAIRE"), roles(routes.get("POST {id}/revoke")));
        assertEquals(Set.of("GESTIONNAIRE", "PROPRIETAIRE"), roles(routes.get("GET ")));
        assertEquals(Set.of("GESTIONNAIRE", "PROPRIETAIRE"), roles(routes.get("GET {id}")));
        for (var method : routes.values()) {
            assertEquals(HttpServletRequest.class, method.getParameterTypes()[0], method.getName());
        }
        assertTrue(routes.get("POST ").getParameterTypes()[2] == InputStream.class);
    }

    @Test
    void eachRouteRequiresItsScope() {
        UUID id = UUID.randomUUID();
        var expires = Instant.now().plusSeconds(60);
        var manage = Set.of(Responses.RECIPIENTS_SCOPE);
        var read = Set.of(Responses.PREPARE_SCOPE, Responses.VALIDATE_SCOPE);
        for (var scope : new String[] {"recipients:manage", "distributions:prepare", "distributions:validate",
                "copies:download", "datasets:read", null}) {
            var who = new AccessTokens.Identity(id, id, expires, id, null, scope);
            assertEquals("recipients:manage".equals(scope), Responses.mayUse(who, manage), String.valueOf(scope));
            assertEquals(scope != null && scope.startsWith("distributions:"), Responses.mayUse(who, read), String.valueOf(scope));
        }
        assertFalse(Responses.mayUse(new AccessTokens.Identity(id, id, expires, null, null, "recipients:manage"), manage));
        assertFalse(Responses.mayUse(null, manage));
        assertTrue(Responses.id(id.toString()).isPresent());
        for (var invalid : new String[] {null, "", "1-1-1-1-1", id + "x", "../" + id}) {
            assertTrue(Responses.id(invalid).isEmpty(), invalid);
        }
    }

    @Test
    void responsesExposeNoInternalField() {
        UUID org = UUID.randomUUID();
        var recipient = new Recipient(UUID.randomUUID(), org, UUID.randomUUID(), "dest@example.invalid", "Étude",
                Instant.parse("2027-01-01T00:00:00Z"), RecipientStatus.ACTIVE, Instant.EPOCH);
        var recipientJson = DistributionJson.recipient(recipient);
        assertEquals(List.of("id", "userId", "email", "purpose", "validUntil", "status", "createdAt"),
                List.copyOf(recipientJson.keySet()));

        var distribution = new Distribution(UUID.randomUUID(), org, UUID.randomUUID(), "mesures.csv",
                DistributionState.PENDING, null, UUID.randomUUID(), Instant.EPOCH, null, null, null, 1);
        var detail = DistributionJson.detail(new DistributionPreparationService.Detail(distribution,
                List.of(new PlannedRecipient(recipient.id(), recipient.userId(), recipient.email(), 3))));
        assertEquals(List.of("id", "datasetId", "datasetName", "state", "failureCode", "recipientCount", "preparedBy",
                "preparedAt", "validatedBy", "validatedAt", "endedAt", "recipients", "validation"),
                List.copyOf(detail.keySet()));
        assertEquals(java.util.Map.of("running", true, "lastFailure", "TIMEOUT"),
                DistributionJson.detail(new DistributionPreparationService.Detail(distribution, List.of()),
                        new ValidationTracker.Status(true, "TIMEOUT")).get("validation"));
        String text = JsonText.write(detail) + JsonText.write(recipientJson);
        for (var internal : new String[] {org.toString(), "organization", "version", "storage", "ttseg", "sha",
                "key", "token"}) {
            assertFalse(text.toLowerCase().contains(internal.toLowerCase()), internal);
        }
        assertTrue(text.contains("\"recipients\":[{\"recipientId\":\"" + recipient.id() + "\""), text);
        assertTrue(text.contains("\"validatedBy\":null"));
    }

    /**
     * WFLYEJB0364 : dans le domaine TupleTrace, une méthode EJB sans métadonnée de sécurité est refusée. Le
     * worker est fermé par défaut et n'admet que le rôle de la route qui l'appelle ; jamais @PermitAll.
     */
    @Test
    void theAsynchronousWorkerAdmitsOnlyTheValidatingRole() throws NoSuchMethodException {
        var type = DistributionValidationWorker.class;
        assertNotNull(type.getAnnotation(DenyAll.class));
        assertNotNull(type.getAnnotation(Stateless.class));
        assertNull(type.getAnnotation(PermitAll.class));
        var validate = type.getMethod("validate", DistributionValidationService.Accepted.class);
        assertNotNull(validate.getAnnotation(jakarta.ejb.Asynchronous.class));
        assertEquals(Set.of("PROPRIETAIRE"), roles(validate));
        assertNull(validate.getAnnotation(PermitAll.class));
        var route = routes(DistributionResource.class).get("POST {id}/validate");
        assertEquals(roles(route), roles(validate), "même rôle que la route appelante");
        for (var method : type.getDeclaredMethods()) {
            if (java.lang.reflect.Modifier.isPublic(method.getModifiers()) && !method.equals(validate)) {
                fail("méthode publique inattendue : " + method.getName());
            }
        }
    }
}
