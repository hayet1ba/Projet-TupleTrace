package tn.supcom.tupletrace.api.investigation;

import jakarta.annotation.Resource;
import jakarta.annotation.security.DenyAll;
import jakarta.annotation.security.RolesAllowed;
import jakarta.ejb.Stateless;
import jakarta.ejb.TransactionManagement;
import jakarta.ejb.TransactionManagementType;
import jakarta.inject.Inject;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.transaction.UserTransaction;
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
import tn.supcom.tupletrace.api.dataset.JsonText;
import tn.supcom.tupletrace.api.dataset.JtaBusinessTransactions;
import tn.supcom.tupletrace.security.AccessTokens;

import javax.sql.DataSource;
import java.io.InputStream;
import java.util.Locale;
import java.util.Optional;
import java.util.UUID;

/**
 * Enquête sur un extrait suspect (BF-INV) : {@code POST /api/investigations/{datasetId}}, corps
 * {@code text/csv}, scope {@code investigations:run}, rôle statutaire ENQUETEUR et permission RBAC
 * {@code perm:investigations:run} (V20). Réponse 200 : le rapport signé (docs/contrat-enquete.md).
 *
 * <p>Même schéma de sécurité que les autres ressources métier : web.xml et AccountAuthentication (IAM)
 * filtrent jeton, scope, rôle et compte actif ; ici {@code @DenyAll} par défaut, {@code @RolesAllowed}
 * appliqué par le conteneur EJB, puis nouvelle vérification du scope et de la permission dynamique (comme
 * pour les distributions : rôle statutaire ET permission). Un jeu d'une autre organisation est
 * introuvable (404). Transactions gérées par le bean : le service ouvre deux transactions courtes (lecture,
 * puis audit) et fait le travail lourd entre les deux, hors transaction.
 *
 * <p>Remise du rapport (SR-AUZ-04) : le service revérifie dans sa transaction finale le rôle et la permission
 * ({@code tt.rbac_allowed}), puis le jeton présenté avec {@link AccessTokens#verify} de l'IAM, la même
 * vérification qu'à l'entrée : expiration, clé de signature, jeton et session non révoqués. Un jeton devenu
 * invalide pendant le calcul : 401, aucun rapport, {@code ACCESS_DENIED} audité.
 */
@Stateless
@TransactionManagement(TransactionManagementType.BEAN)
@DenyAll
@Path("/investigations")
public class InvestigationResource {
    static final String SCOPE = "investigations:run";
    /** Groupe posé par l'IAM quand la permission RBAC est accordée au rôle (tt.rbac_permissions). */
    static final String PERMISSION = "perm:" + SCOPE;
    static final String RETRY_AFTER_SECONDS = "30";
    private static final System.Logger LOG = System.getLogger(InvestigationResource.class.getName());

    @Resource UserTransaction transaction;
    @Resource(lookup = "java:/jdbc/TupleTraceDS") DataSource database;
    @Inject InvestigationLimiter limiter;
    @Inject InvestigationEnvironment environment;
    @Inject AccessTokens tokens;

    @POST
    @Path("{datasetId}")
    @RolesAllowed("ENQUETEUR")
    @Produces(MediaType.APPLICATION_JSON)
    public Response investigate(@Context HttpServletRequest request, @PathParam("datasetId") String datasetId,
                                @HeaderParam(HttpHeaders.CONTENT_TYPE) String contentType, InputStream body) {
        var who = (AccessTokens.Identity) request.getAttribute(AccessTokens.Identity.class.getName());
        if (!mayUse(who) || !request.isUserInRole(PERMISSION)) {
            return refusal(403);
        }
        var bearer = bearer(request.getHeader(HttpHeaders.AUTHORIZATION));
        if (bearer.isEmpty()) {
            return refusal(401);
        }
        if (request.getQueryString() != null) {
            return refusal(400);
        }
        var dataset = canonicalUuid(datasetId);
        if (dataset.isEmpty()) {
            return refusal(404);
        }
        UUID correlation = RequestCorrelation.current(request);
        try {
            var service = InvestigationService.create(new InvestigationAuditTrail(), limiter, environment);
            var signed = service.investigate(new JtaBusinessTransactions(transaction, database), who, correlation,
                    dataset.get(), contentType, body, db -> stillValid(tokens, db, bearer.get(), who));
            return Response.ok().header("Cache-Control", "no-store").type(MediaType.APPLICATION_JSON_TYPE)
                    .entity(JsonText.write(signed.toJson())).build();
        } catch (InvestigationException refused) {
            var level = refused.reason().status() >= 500 ? System.Logger.Level.WARNING : System.Logger.Level.INFO;
            String cause = refused.getCause() == null ? "" : " (cause " + refused.getCause().getClass().getSimpleName() + ")";
            LOG.log(level, "Enquête refusée : {0} {1}{2} (correlation {3})", refused.reason(), refused.detail(), cause,
                    correlation);
            return refusal(refused.reason().status());
        }
    }

    /** Défense en profondeur : identité complète posée par AccountAuthentication, et le scope de la route. */
    static boolean mayUse(AccessTokens.Identity who) {
        return who != null && who.organization() != null && who.subject() != null && SCOPE.equals(who.oauthScope());
    }

    /** Le jeton du schéma Bearer (déjà admis par l'IAM), ou vide. */
    static Optional<String> bearer(String header) {
        if (header == null || header.length() <= 7 || !header.regionMatches(true, 0, "Bearer ", 0, 7)) {
            return Optional.empty();
        }
        return Optional.of(header.substring(7));
    }

    /**
     * Le même jeton, revérifié par l'IAM sur la connexion de la transaction finale : faux s'il est devenu invalide
     * (expiré, révoqué, session révoquée : {@code IllegalArgumentException}, comme à l'entrée) ou s'il désigne un
     * autre jeton que celui de la requête. Une panne (base, clé illisible) remonte : 503.
     */
    static boolean stillValid(AccessTokens tokens, java.sql.Connection db, String bearer, AccessTokens.Identity who)
            throws Exception {
        try {
            var current = tokens.verify(db, bearer);
            return current.tokenId().equals(who.tokenId()) && current.subject().equals(who.subject());
        } catch (IllegalArgumentException invalidToken) {
            return false;
        }
    }

    /** UUID sous forme canonique (minuscules, avec tirets) ; sinon vide, soit 404. */
    static Optional<UUID> canonicalUuid(String text) {
        if (text == null || text.length() != 36) {
            return Optional.empty();
        }
        try {
            var id = UUID.fromString(text);
            return id.toString().equals(text.toLowerCase(Locale.ROOT)) ? Optional.of(id) : Optional.empty();
        } catch (IllegalArgumentException invalid) {
            return Optional.empty();
        }
    }

    /** Seulement le code (et Retry-After pour 429 et 503) : le corps problem+json vient de ProblemResponses. */
    static Response refusal(int status) {
        var response = Response.status(status).header("Cache-Control", "no-store");
        if (status == 429 || status == 503) {
            response.header("Retry-After", RETRY_AFTER_SECONDS);
        }
        return response.build();
    }
}
