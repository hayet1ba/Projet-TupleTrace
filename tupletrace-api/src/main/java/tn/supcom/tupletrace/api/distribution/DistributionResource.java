package tn.supcom.tupletrace.api.distribution;

import jakarta.annotation.Resource;
import jakarta.annotation.security.DenyAll;
import jakarta.annotation.security.RolesAllowed;
import jakarta.ejb.Stateless;
import jakarta.ejb.TransactionManagement;
import jakarta.ejb.TransactionManagementType;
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
import tn.supcom.tupletrace.api.RequestCorrelation;
import tn.supcom.tupletrace.api.dataset.BusinessTransactions;
import tn.supcom.tupletrace.api.dataset.JtaBusinessTransactions;

import javax.sql.DataSource;
import java.io.InputStream;
import java.util.Set;

/**
 * Distributions (BF-FP-02), lot 3b-1 : préparation, annulation et lectures.
 * <ul>
 *   <li>{@code POST /api/distributions} et {@code POST /api/distributions/{id}/cancel} : scope
 *       {@code distributions:prepare}, rôle GESTIONNAIRE ;</li>
 *   <li>{@code GET /api/distributions} et {@code GET /api/distributions/{id}} : scope
 *       {@code distributions:prepare} (GESTIONNAIRE) ou {@code distributions:validate} (PROPRIETAIRE).</li>
 * </ul>
 * La validation et la révocation (lot 3b-2) ne sont pas encore servies. Une distribution d'une autre
 * organisation est introuvable (404).
 */
@Stateless
@TransactionManagement(TransactionManagementType.BEAN)
@DenyAll
@Path("/distributions")
public class DistributionResource {
    private static final Set<String> PREPARE = Set.of(Responses.PREPARE_SCOPE);
    private static final Set<String> READ = Set.of(Responses.PREPARE_SCOPE, Responses.VALIDATE_SCOPE);

    @Resource UserTransaction transaction;
    @Resource(lookup = "java:/jdbc/TupleTraceDS") DataSource database;
    private final DistributionPreparationService distributions = DistributionPreparationService.create();

    private BusinessTransactions transactions() {
        return new JtaBusinessTransactions(transaction, database);
    }

    @POST
    @RolesAllowed("GESTIONNAIRE")
    @Produces(MediaType.APPLICATION_JSON)
    public Response prepare(@Context HttpServletRequest request,
                            @HeaderParam(HttpHeaders.CONTENT_TYPE) String contentType, InputStream body) {
        var who = Responses.identity(request);
        if (!Responses.mayUse(who, PREPARE)) {
            return Responses.forbidden();
        }
        if (request.getQueryString() != null) {
            return Responses.refusal(400);
        }
        try {
            var created = distributions.prepare(transactions(), who, RequestCorrelation.current(request), contentType, body);
            return Responses.ok(201, DistributionJson.detail(created));
        } catch (DistributionException refused) {
            return Responses.refusal(refused, request);
        }
    }

    @GET
    @RolesAllowed({"GESTIONNAIRE", "PROPRIETAIRE"})
    @Produces(MediaType.APPLICATION_JSON)
    public Response list(@Context HttpServletRequest request) {
        var who = Responses.identity(request);
        if (!Responses.mayUse(who, READ)) {
            return Responses.forbidden();
        }
        if (request.getQueryString() != null) {
            return Responses.refusal(400);
        }
        try {
            return Responses.ok(200, DistributionJson.summaries(distributions.list(transactions(), who)));
        } catch (DistributionException refused) {
            return Responses.refusal(refused, request);
        }
    }

    @GET
    @Path("{id}")
    @RolesAllowed({"GESTIONNAIRE", "PROPRIETAIRE"})
    @Produces(MediaType.APPLICATION_JSON)
    public Response item(@Context HttpServletRequest request, @PathParam("id") String id) {
        var who = Responses.identity(request);
        if (!Responses.mayUse(who, READ)) {
            return Responses.forbidden();
        }
        if (request.getQueryString() != null) {
            return Responses.refusal(400);
        }
        var distributionId = Responses.id(id);
        if (distributionId.isEmpty()) {
            return Responses.refusal(404);
        }
        try {
            return Responses.ok(200, DistributionJson.detail(distributions.get(transactions(), who, distributionId.get())));
        } catch (DistributionException refused) {
            return Responses.refusal(refused, request);
        }
    }

    @POST
    @Path("{id}/cancel")
    @RolesAllowed("GESTIONNAIRE")
    @Produces(MediaType.APPLICATION_JSON)
    public Response cancel(@Context HttpServletRequest request, @PathParam("id") String id) {
        var who = Responses.identity(request);
        if (!Responses.mayUse(who, PREPARE)) {
            return Responses.forbidden();
        }
        if (request.getQueryString() != null) {
            return Responses.refusal(400);
        }
        var distributionId = Responses.id(id);
        if (distributionId.isEmpty()) {
            return Responses.refusal(404);
        }
        try {
            var cancelled = distributions.cancel(transactions(), who, RequestCorrelation.current(request),
                    distributionId.get());
            return Responses.ok(200, DistributionJson.detail(cancelled));
        } catch (DistributionException refused) {
            return Responses.refusal(refused, request);
        }
    }
}
