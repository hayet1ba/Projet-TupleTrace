package tn.supcom.tupletrace.api.distribution;

import tn.supcom.tupletrace.security.AccessTokens;
import jakarta.annotation.Resource;
import jakarta.annotation.security.DenyAll;
import jakarta.annotation.security.RolesAllowed;
import jakarta.ejb.Stateless;
import jakarta.ejb.TransactionManagement;
import jakarta.ejb.TransactionManagementType;
import jakarta.inject.Inject;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.transaction.UserTransaction;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.HeaderParam;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.PathParam;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.Context;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.core.StreamingOutput;
import tn.supcom.tupletrace.api.RequestCorrelation;
import tn.supcom.tupletrace.api.dataset.BusinessTransactions;
import tn.supcom.tupletrace.api.dataset.JtaBusinessTransactions;

import javax.sql.DataSource;
import java.io.InputStream;
import java.util.Collections;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * Copies du destinataire (BF-FP-04), lot 3b-3 : rôle DESTINATAIRE, scope {@code copies:download}.
 * <ul>
 *   <li>{@code GET /api/copies} : ses propres copies servables ;</li>
 *   <li>{@code POST /api/copies/{id}/links} : crée un lien ; le jeton n'est rendu qu'une fois ;</li>
 *   <li>{@code GET /api/copies/{id}/download} : télécharge, avec le jeton dans {@code X-Download-Token}
 *       (jamais dans l'URL). Tout refus donne 404, sans motif.</li>
 * </ul>
 * La copie d'un autre compte ou d'une autre organisation est introuvable (404).
 */
@Stateless
@TransactionManagement(TransactionManagementType.BEAN)
@DenyAll
@Path("/copies")
public class CopyResource {
    static final String TOKEN_HEADER = "X-Download-Token";
    static final String FILE_NAME = "copie-tupletrace.csv";
    private static final Set<String> COPIES = Set.of(Responses.COPIES_SCOPE);

    @Resource UserTransaction transaction;
    @Resource(lookup = "java:/jdbc/TupleTraceDS") DataSource database;
    @Inject CopyStorage storage;

    private BusinessTransactions transactions(AccessTokens.Identity who) {
        return new JtaBusinessTransactions(transaction, database, who);
    }

    private CopyService copies() {
        return CopyService.create(storage::contents);
    }

    @GET
    @RolesAllowed("DESTINATAIRE")
    @Produces(MediaType.APPLICATION_JSON)
    public Response list(@Context HttpServletRequest request) {
        var who = Responses.identity(request);
        if (!Responses.mayUse(who, COPIES)) {
            return Responses.forbidden();
        }
        if (request.getQueryString() != null) {
            return Responses.refusal(400);
        }
        try {
            return Responses.ok(200, DistributionJson.copies(copies().list(transactions(who), who)));
        } catch (DistributionException refused) {
            return Responses.refusal(refused, request);
        }
    }

    @POST
    @Path("{id}/links")
    @RolesAllowed("DESTINATAIRE")
    @Produces(MediaType.APPLICATION_JSON)
    public Response createLink(@Context HttpServletRequest request, @PathParam("id") String id,
                               @HeaderParam(HttpHeaders.CONTENT_TYPE) String contentType, InputStream body) {
        var who = Responses.identity(request);
        if (!Responses.mayUse(who, COPIES)) {
            return Responses.forbidden();
        }
        if (request.getQueryString() != null) {
            return Responses.refusal(400);
        }
        var copyId = Responses.id(id);
        if (copyId.isEmpty()) {
            return Responses.refusal(404);
        }
        try {
            var link = copies().createLink(transactions(who), who, RequestCorrelation.current(request), copyId.get(),
                    contentType, body);
            return Responses.ok(201, DistributionJson.link(link));
        } catch (DistributionException refused) {
            return Responses.refusal(refused, request);
        }
    }

    /** Pas de {@code @Produces} : un client qui accepte JSON pour les erreurs ne doit pas recevoir 406. */
    @GET
    @Path("{id}/download")
    @RolesAllowed("DESTINATAIRE")
    public Response download(@Context HttpServletRequest request, @PathParam("id") String id) {
        var who = Responses.identity(request);
        if (!Responses.mayUse(who, COPIES)) {
            return Responses.forbidden();
        }
        if (request.getQueryString() != null) {
            return Responses.refusal(400);
        }
        try {
            var delivery = copies().download(transactions(who), who, RequestCorrelation.current(request),
                    Responses.id(id), singleHeader(request, TOKEN_HEADER).orElse(null));
            return attachment(delivery);
        } catch (DistributionException refused) {
            return Responses.refusal(refused, request);
        }
    }

    /** Valeur d'un en-tête présent exactement une fois ; un en-tête répété est traité comme absent. */
    static Optional<String> singleHeader(HttpServletRequest request, String name) {
        var values = request.getHeaders(name);
        if (values == null) {
            return Optional.empty();
        }
        var all = Collections.list(values);
        return all.size() == 1 ? Optional.ofNullable(all.getFirst()) : Optional.empty();
    }

    /** En-têtes de la réponse de téléchargement : pièce jointe à nom fixe, jamais mise en cache ni interprétée. */
    static final Map<String, String> DOWNLOAD_HEADERS = Map.of(
            "Content-Type", "text/csv; charset=utf-8",
            "Content-Disposition", "attachment; filename=\"" + FILE_NAME + "\"",
            "Cache-Control", "no-store",
            "X-Content-Type-Options", "nosniff");

    /** Réponse de téléchargement : le corps n'est écrit qu'après la validation de la transaction. */
    static Response attachment(CopyService.Delivery delivery) {
        var response = Response.ok(body(delivery));
        DOWNLOAD_HEADERS.forEach(response::header);
        return response.build();
    }

    static StreamingOutput body(CopyService.Delivery delivery) {
        return delivery::writeTo;
    }
}
