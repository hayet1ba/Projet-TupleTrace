package tn.supcom.tupletrace.api.distribution;

import tn.supcom.tupletrace.security.AccessTokens;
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
 * Profils de destinataires (BF-FP-01), scope {@code recipients:manage}, rôle GESTIONNAIRE :
 * {@code POST/GET /api/recipients}, {@code GET /api/recipients/{id}}, {@code POST /api/recipients/{id}/revoke}.
 * Aucune modification ni suppression : la validité ne se raccourcit pas par l'API dans ce lot.
 *
 * <p>Même schéma de sécurité que DatasetResource : web.xml et AccountAuthentication (Chaima) filtrent
 * scope, rôle et compte actif ; ici {@code @DenyAll} par défaut, {@code @RolesAllowed} appliqué par le
 * conteneur EJB, puis nouvelle vérification du scope et contrôle d'objet par organisation (404).
 * Transactions gérées par le bean : chaque service ouvre une transaction courte.
 */
@Stateless
@TransactionManagement(TransactionManagementType.BEAN)
@DenyAll
@Path("/recipients")
public class RecipientResource {
    private static final Set<String> SCOPES = Set.of(Responses.RECIPIENTS_SCOPE);

    @Resource UserTransaction transaction;
    @Resource(lookup = "java:/jdbc/TupleTraceDS") DataSource database;
    private final RecipientService recipients = RecipientService.create();

    private BusinessTransactions transactions(AccessTokens.Identity who) {
        return new JtaBusinessTransactions(transaction, database, who);
    }

    @POST
    @RolesAllowed("GESTIONNAIRE")
    @Produces(MediaType.APPLICATION_JSON)
    public Response register(@Context HttpServletRequest request,
                             @HeaderParam(HttpHeaders.CONTENT_TYPE) String contentType, InputStream body) {
        var who = Responses.identity(request);
        if (!Responses.mayUse(who, SCOPES)) {
            return Responses.forbidden();
        }
        if (request.getQueryString() != null) {
            return Responses.refusal(400);
        }
        try {
            var created = recipients.register(transactions(who), who, RequestCorrelation.current(request), contentType, body);
            return Responses.ok(201, DistributionJson.recipient(created));
        } catch (DistributionException refused) {
            return Responses.refusal(refused, request);
        }
    }

    @GET
    @RolesAllowed("GESTIONNAIRE")
    @Produces(MediaType.APPLICATION_JSON)
    public Response list(@Context HttpServletRequest request) {
        var who = Responses.identity(request);
        if (!Responses.mayUse(who, SCOPES)) {
            return Responses.forbidden();
        }
        if (request.getQueryString() != null) {
            return Responses.refusal(400);
        }
        try {
            return Responses.ok(200, DistributionJson.recipients(recipients.list(transactions(who), who)));
        } catch (DistributionException refused) {
            return Responses.refusal(refused, request);
        }
    }

    @GET
    @Path("{id}")
    @RolesAllowed("GESTIONNAIRE")
    @Produces(MediaType.APPLICATION_JSON)
    public Response item(@Context HttpServletRequest request, @PathParam("id") String id) {
        var who = Responses.identity(request);
        if (!Responses.mayUse(who, SCOPES)) {
            return Responses.forbidden();
        }
        if (request.getQueryString() != null) {
            return Responses.refusal(400);
        }
        var recipientId = Responses.id(id);
        if (recipientId.isEmpty()) {
            return Responses.refusal(404);
        }
        try {
            return Responses.ok(200, DistributionJson.recipient(recipients.get(transactions(who), who, recipientId.get())));
        } catch (DistributionException refused) {
            return Responses.refusal(refused, request);
        }
    }

    @POST
    @Path("{id}/revoke")
    @RolesAllowed("GESTIONNAIRE")
    @Produces(MediaType.APPLICATION_JSON)
    public Response revoke(@Context HttpServletRequest request, @PathParam("id") String id) {
        var who = Responses.identity(request);
        if (!Responses.mayUse(who, SCOPES)) {
            return Responses.forbidden();
        }
        if (request.getQueryString() != null) {
            return Responses.refusal(400);
        }
        var recipientId = Responses.id(id);
        if (recipientId.isEmpty()) {
            return Responses.refusal(404);
        }
        try {
            var revoked = recipients.revoke(transactions(who), who, RequestCorrelation.current(request), recipientId.get());
            return Responses.ok(200, DistributionJson.recipient(revoked));
        } catch (DistributionException refused) {
            return Responses.refusal(refused, request);
        }
    }
}
