package tn.supcom.tupletrace.api.distribution;

import jakarta.annotation.security.DenyAll;
import jakarta.annotation.security.RolesAllowed;
import jakarta.ejb.Stateless;
import jakarta.ejb.TransactionManagement;
import jakarta.ejb.TransactionManagementType;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.Produces;
import org.junit.jupiter.api.Test;
import tn.supcom.tupletrace.domain.distribution.RecipientCopy;

import java.io.ByteArrayOutputStream;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.*;

/** Contrat de la ressource des copies : routes, rôle, en-têtes du téléchargement, aucun champ interne. */
class CopyResourceTest {

    private static Map<String, Method> routes() {
        return Arrays.stream(CopyResource.class.getDeclaredMethods())
                .filter(m -> m.isAnnotationPresent(GET.class) || m.isAnnotationPresent(POST.class))
                .collect(Collectors.toMap(m -> (m.isAnnotationPresent(GET.class) ? "GET " : "POST ")
                        + (m.isAnnotationPresent(Path.class) ? m.getAnnotation(Path.class).value() : ""), m -> m));
    }

    @Test
    void copiesAreServedOnlyToTheRecipientRole() {
        var type = CopyResource.class;
        assertEquals("/copies", type.getAnnotation(Path.class).value());
        assertNotNull(type.getAnnotation(DenyAll.class));
        assertNotNull(type.getAnnotation(Stateless.class));
        assertEquals(TransactionManagementType.BEAN, type.getAnnotation(TransactionManagement.class).value());
        var routes = routes();
        assertEquals(Set.of("GET ", "POST {id}/links", "GET {id}/download"), routes.keySet());
        for (var method : routes.values()) {
            assertEquals(Set.of("DESTINATAIRE"), Set.of(method.getAnnotation(RolesAllowed.class).value()));
            assertEquals(HttpServletRequest.class, method.getParameterTypes()[0]);
        }
        assertNull(routes.get("GET {id}/download").getAnnotation(Produces.class),
                "pas de négociation : une erreur reste un problem+json");
        assertEquals(Set.of("copies:download"), Set.of(Responses.COPIES_SCOPE));
    }

    @Test
    void theDownloadIsAnAttachmentNeverCachedNorSniffed() throws Exception {
        assertEquals(Map.of(
                "Content-Type", "text/csv; charset=utf-8",
                "Content-Disposition", "attachment; filename=\"copie-tupletrace.csv\"",
                "Cache-Control", "no-store",
                "X-Content-Type-Options", "nosniff"), CopyResource.DOWNLOAD_HEADERS);
        var out = new ByteArrayOutputStream();
        CopyResource.body(sink -> sink.write("id\n1\n".getBytes(StandardCharsets.UTF_8))).write(out);
        assertEquals("id\n1\n", out.toString(StandardCharsets.UTF_8));
    }

    private static HttpServletRequest requestWith(List<String> tokens) {
        InvocationHandler handler = (proxy, method, args) -> "getHeaders".equals(method.getName())
                ? Collections.enumeration(tokens) : null;
        return (HttpServletRequest) Proxy.newProxyInstance(CopyResourceTest.class.getClassLoader(),
                new Class<?>[] {HttpServletRequest.class}, handler);
    }

    @Test
    void aRepeatedTokenHeaderCountsAsAbsent() {
        assertEquals("a", CopyResource.singleHeader(requestWith(List.of("a")), CopyResource.TOKEN_HEADER).orElseThrow());
        assertTrue(CopyResource.singleHeader(requestWith(List.of()), CopyResource.TOKEN_HEADER).isEmpty());
        assertTrue(CopyResource.singleHeader(requestWith(List.of("a", "b")), CopyResource.TOKEN_HEADER).isEmpty());
    }

    @Test
    void theCopyListExposesNoInternalField() {
        var copies = DistributionJson.copies(List.of(new RecipientCopy(UUID.randomUUID(), "mesures.csv", 12, 2)));
        assertEquals(List.of("id", "datasetName", "rowCount", "remainingDownloads"), List.copyOf(copies.getFirst().keySet()));
        assertEquals(12L, copies.getFirst().get("rowCount"));
        assertEquals(2, copies.getFirst().get("remainingDownloads"));
    }
}
