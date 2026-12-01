package tn.supcom.tupletrace.api.dataset;

import jakarta.annotation.Resource;
import jakarta.annotation.security.DenyAll;
import jakarta.annotation.security.RolesAllowed;
import jakarta.ejb.Stateless;
import jakarta.ejb.TransactionManagement;
import jakarta.ejb.TransactionManagementType;
import jakarta.inject.Inject;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.transaction.UserTransaction;
import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.HeaderParam;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.Context;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import tn.supcom.tupletrace.api.RequestCorrelation;
import tn.supcom.tupletrace.domain.dataset.DatasetSummary;
import tn.supcom.tupletrace.security.AccessTokens;

import javax.sql.DataSource;
import java.io.InputStream;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * {@code POST /api/datasets} : import d'un CSV (multipart : partie « config » puis partie « file »).
 *
 * <p>Contrôles d'accès, du plus extérieur au plus intérieur :
 * <ol>
 *   <li>web.xml (Chaima) : route réservée au rôle PROPRIETAIRE ;</li>
 *   <li>AccountAuthentication (Chaima) : jeton valide, compte actif, scope {@code datasets:import},
 *       rôle PROPRIETAIRE ;</li>
 *   <li>ici : {@code @DenyAll} par défaut, {@code @RolesAllowed("PROPRIETAIRE")} appliqué par le
 *       conteneur EJB, puis nouvelle vérification de l'identité et du scope.</li>
 * </ol>
 *
 * <p>{@code @TransactionManagement(BEAN)} : aucune transaction n'est ouverte par le conteneur
 * autour de la méthode, donc la lecture et le chiffrement des 50 Mio se font hors transaction ; le
 * service ouvre lui-même une transaction courte (UserTransaction, autorisée seulement dans ce mode).
 *
 * <p>Pas d'ExceptionMapper : les refus métier sont convertis ici en code HTTP. Un EJB enveloppe de
 * toute façon les exceptions non applicatives dans une EJBException, qu'aucun mapper dédié ne
 * verrait. Le corps des erreurs est écrit par ProblemResponses (problem+json + traceId).
 */
@Stateless
@TransactionManagement(TransactionManagementType.BEAN)
@DenyAll
@Path("/datasets")
public class DatasetResource {
    static final String IMPORT_SCOPE = "datasets:import";
    static final String RETRY_AFTER_SECONDS = "30";

    @Resource UserTransaction transaction;
    @Resource(lookup = "java:/jdbc/TupleTraceDS") DataSource database;
    @Inject DatasetImportConfiguration imports;

    @POST
    @RolesAllowed("PROPRIETAIRE")
    @Consumes(MediaType.MULTIPART_FORM_DATA)
    @Produces(MediaType.APPLICATION_JSON)
    public Response importDataset(@Context HttpServletRequest request,
                                  @HeaderParam(HttpHeaders.CONTENT_TYPE) String contentType,
                                  InputStream body) {
        var who = (AccessTokens.Identity) request.getAttribute(AccessTokens.Identity.class.getName());
        if (!mayImport(who)) {
            return Response.status(Response.Status.FORBIDDEN).build();
        }
        if (request.getQueryString() != null) {
            return Response.status(Response.Status.BAD_REQUEST).build(); // aucun paramètre accepté
        }
        try {
            var summary = imports.service().importDataset(new JtaBusinessTransactions(transaction, database),
                    who, RequestCorrelation.current(request), contentType, body);
            return Response.status(Response.Status.CREATED).header("Cache-Control", "no-store")
                    .entity(json(summary)).build();
        } catch (DatasetImportException refused) {
            return refusal(refused.reason());
        }
    }

    /** Défense en profondeur : identité posée par AccountAuthentication, organisation et scope d'import. */
    static boolean mayImport(AccessTokens.Identity who) {
        return who != null && who.organization() != null && who.subject() != null
                && IMPORT_SCOPE.equals(who.oauthScope());
    }

    /** Réponse d'erreur : seulement le code (et Retry-After pour 429/503), le corps vient de ProblemResponses. */
    static Response refusal(DatasetImportException.Reason reason) {
        var response = Response.status(reason.status()).header("Cache-Control", "no-store");
        if (reason.status() == 429 || reason.status() == 503) {
            response.header("Retry-After", RETRY_AFTER_SECONDS);
        }
        return response.build();
    }

    /** Forme attendue par le frontend : {id, name, version, rows, status}. */
    static Map<String, Object> json(DatasetSummary summary) {
        var body = new LinkedHashMap<String, Object>();
        body.put("id", summary.dataset().id().toString());
        body.put("name", summary.dataset().name());
        body.put("version", summary.latestVersion());
        body.put("rows", summary.rowCount());
        body.put("status", summary.dataset().status().name());
        return body;
    }
}
