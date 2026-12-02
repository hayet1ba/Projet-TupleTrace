package tn.supcom.tupletrace.api.distribution;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import tn.supcom.tupletrace.api.RequestCorrelation;
import tn.supcom.tupletrace.api.dataset.JsonText;
import tn.supcom.tupletrace.security.AccessTokens;

import java.util.Optional;
import java.util.Set;
import java.util.UUID;

/** Outils communs aux ressources de distribution : identité, scope, réponses et refus. */
final class Responses {
    static final String RECIPIENTS_SCOPE = "recipients:manage";
    static final String PREPARE_SCOPE = "distributions:prepare";
    static final String VALIDATE_SCOPE = "distributions:validate";
    static final String COPIES_SCOPE = "copies:download";
    static final String RETRY_AFTER_SECONDS = "30";
    private static final System.Logger LOG = System.getLogger(Responses.class.getName());

    private Responses() {}

    static AccessTokens.Identity identity(HttpServletRequest request) {
        return (AccessTokens.Identity) request.getAttribute(AccessTokens.Identity.class.getName());
    }

    /** Défense en profondeur : identité complète posée par AccountAuthentication et scope de la route. */
    static boolean mayUse(AccessTokens.Identity who, Set<String> scopes) {
        return who != null && who.organization() != null && who.subject() != null
                && who.oauthScope() != null && scopes.contains(who.oauthScope());
    }

    /** UUID canonique de l'URL (AccountAuthentication l'exige déjà) ; sinon vide, soit 404. */
    static Optional<UUID> id(String text) {
        return JsonRequests.uuid(text);
    }

    /** Corps JSON écrit par JsonText, jamais mis en cache. */
    static Response ok(int status, Object body) {
        return Response.status(status).header("Cache-Control", "no-store").type(MediaType.APPLICATION_JSON_TYPE)
                .entity(JsonText.write(body)).build();
    }

    static Response forbidden() {
        return refusal(Response.Status.FORBIDDEN.getStatusCode());
    }

    /** Seulement le code (et Retry-After pour 429/503) : le corps problem+json vient de ProblemResponses. */
    static Response refusal(int status) {
        var response = Response.status(status).header("Cache-Control", "no-store");
        if (status == 429 || status == 503) {
            response.header("Retry-After", RETRY_AFTER_SECONDS);
        }
        return response.build();
    }

    /** Journalise le motif et la corrélation (jamais une valeur saisie), puis renvoie le code du refus. */
    static Response refusal(DistributionException refused, HttpServletRequest request) {
        var level = refused.reason().status() >= 500 ? System.Logger.Level.WARNING : System.Logger.Level.INFO;
        String cause = refused.getCause() == null ? "" : " (cause " + refused.getCause().getClass().getSimpleName() + ")";
        LOG.log(level, "Distribution refusée : {0} {1}{2} (correlation {3})",
                refused.reason(), refused.detail(), cause, RequestCorrelation.current(request));
        return refusal(refused.reason().status());
    }
}
