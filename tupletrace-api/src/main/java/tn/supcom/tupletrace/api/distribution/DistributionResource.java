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
import tn.supcom.tupletrace.api.RequestCorrelation;
import tn.supcom.tupletrace.api.dataset.BusinessTransactions;
import tn.supcom.tupletrace.api.dataset.JtaBusinessTransactions;

import javax.sql.DataSource;
import java.io.InputStream;
import java.time.Instant;
import java.util.Optional;
import java.util.Set;

/**
 * Distributions (BF-FP-02, 03, 05).
 * <ul>
 *   <li>{@code POST /api/distributions} : scope {@code distributions:prepare}, rôle GESTIONNAIRE ;</li>
 *   <li>{@code POST /api/distributions/{id}/cancel} : GESTIONNAIRE avec {@code distributions:prepare}, ou
 *       PROPRIETAIRE avec {@code distributions:validate} ;</li>
 *   <li>{@code GET /api/distributions} et {@code GET /api/distributions/{id}} : scope
 *       {@code distributions:prepare} (GESTIONNAIRE) ou {@code distributions:validate} (PROPRIETAIRE) ;</li>
 *   <li>{@code POST /api/distributions/{id}/validate} (202, asynchrone) et {@code POST /api/distributions/{id}/revoke} :
 *       scope {@code distributions:validate}, rôle PROPRIETAIRE, MFA récente revérifiée ici.</li>
 * </ul>
 * Une distribution d'une autre organisation est introuvable (404).
 */
@Stateless
@TransactionManagement(TransactionManagementType.BEAN)
@DenyAll
@Path("/distributions")
public class DistributionResource {
    private static final Set<String> PREPARE = Set.of(Responses.PREPARE_SCOPE);
    private static final Set<String> READ = Set.of(Responses.PREPARE_SCOPE, Responses.VALIDATE_SCOPE);
    private static final Set<String> VALIDATE = Set.of(Responses.VALIDATE_SCOPE);

    @Resource UserTransaction transaction;
    @Resource(lookup = "java:/jdbc/TupleTraceDS") DataSource database;
    @Inject ValidationTracker tracker;
    @Inject ValidationEnvironment environment;
    @Inject DistributionValidationWorker worker;
    private final DistributionPreparationService distributions = DistributionPreparationService.create();

    private BusinessTransactions transactions(AccessTokens.Identity who) {
        return new JtaBusinessTransactions(transaction, database, who);
    }

    private DistributionValidationService validations() {
        return DistributionValidationService.create(tracker, environment::resources);
    }

    /** Le scope du jeton correspond au rôle : prepare pour GESTIONNAIRE, validate pour PROPRIETAIRE. */
    static boolean scopeMatchesRole(String scope, boolean gestionnaire, boolean proprietaire) {
        return (Responses.PREPARE_SCOPE.equals(scope) && gestionnaire)
                || (Responses.VALIDATE_SCOPE.equals(scope) && proprietaire);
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
            var created = distributions.prepare(transactions(who), who, RequestCorrelation.current(request), contentType, body);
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
            return Responses.ok(200, DistributionJson.summaries(distributions.list(transactions(who), who)));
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
            var detail = distributions.get(transactions(who), who, distributionId.get());
            return Responses.ok(200, DistributionJson.detail(detail, tracker.status(distributionId.get())));
        } catch (DistributionException refused) {
            return Responses.refusal(refused, request);
        }
    }

    @POST
    @Path("{id}/cancel")
    @RolesAllowed({"GESTIONNAIRE", "PROPRIETAIRE"})
    @Produces(MediaType.APPLICATION_JSON)
    public Response cancel(@Context HttpServletRequest request, @PathParam("id") String id) {
        var who = Responses.identity(request);
        if (!Responses.mayUse(who, READ) || !scopeMatchesRole(who.oauthScope(),
                request.isUserInRole("GESTIONNAIRE"), request.isUserInRole("PROPRIETAIRE"))) {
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
            // Le suivi des validations n'est consulté qu'après la lecture filtrée par organisation (404 d'abord).
            var cancelled = distributions.cancel(transactions(who), who, RequestCorrelation.current(request),
                    distributionId.get(), tracker::isRunning);
            return Responses.ok(200, DistributionJson.detail(cancelled));
        } catch (DistributionException refused) {
            return Responses.refusal(refused, request);
        }
    }

    @POST
    @Path("{id}/validate")
    @RolesAllowed("PROPRIETAIRE")
    @Produces(MediaType.APPLICATION_JSON)
    public Response validate(@Context HttpServletRequest request, @PathParam("id") String id) {
        var who = Responses.identity(request);
        if (!Responses.mayUse(who, VALIDATE) || !who.hasRecentTotp(Instant.now())) {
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
            var accepted = validations().start(transactions(who), who, RequestCorrelation.current(request),
                    distributionId.get());
            try {
                worker.validate(accepted);
            } catch (RuntimeException unavailable) {
                tracker.finish(distributionId.get(), Optional.of(ValidationFailure.Code.UNAVAILABLE));
                throw new DistributionException(DistributionException.Reason.UNAVAILABLE, "validation non lancée",
                        unavailable);
            }
            var detail = distributions.get(transactions(who), who, distributionId.get());
            return Responses.ok(202, DistributionJson.detail(detail, tracker.status(distributionId.get())));
        } catch (DistributionException refused) {
            return Responses.refusal(refused, request);
        }
    }

    @POST
    @Path("{id}/revoke")
    @RolesAllowed("PROPRIETAIRE")
    @Produces(MediaType.APPLICATION_JSON)
    public Response revoke(@Context HttpServletRequest request, @PathParam("id") String id) {
        var who = Responses.identity(request);
        if (!Responses.mayUse(who, VALIDATE) || !who.hasRecentTotp(Instant.now())) {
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
            validations().revoke(transactions(who), who, RequestCorrelation.current(request), distributionId.get());
            return Responses.ok(200, DistributionJson.detail(distributions.get(transactions(who), who, distributionId.get())));
        } catch (DistributionException refused) {
            return Responses.refusal(refused, request);
        }
    }
}
