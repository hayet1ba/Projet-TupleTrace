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
import tn.supcom.tupletrace.domain.dataset.DatasetSummary;
import tn.supcom.tupletrace.security.AccessTokens;

import javax.sql.DataSource;
import java.io.InputStream;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * Routes des jeux de données (contrats : docs/contrat-import-datasets.md et
 * docs/contrat-protection-datasets.md) :
 * <ul>
 *   <li>{@code POST /api/datasets} : import d'un CSV (multipart : « config » puis « file »), scope
 *       {@code datasets:import} ;</li>
 *   <li>{@code GET /api/datasets} et {@code GET /api/datasets/{id}} : lecture, scope {@code datasets:read} ;</li>
 *   <li>{@code POST /api/datasets/{id}/protect} : protection par filigrane, scope {@code datasets:protect}.</li>
 * </ul>
 * Le téléchargement n'existe pas : l'original ne sort jamais (SR-CON-02), et la copie protégée
 * attend un scope dédié.
 *
 * <p>Contrôles d'accès, du plus extérieur au plus intérieur :
 * <ol>
 *   <li>web.xml : groupes de permissions calculés depuis les affectations PostgreSQL ;</li>
 *   <li>AccountAuthentication : compte et organisation actifs, scope exact et permission de la route ;</li>
 *   <li>ici : {@code @DenyAll} par défaut, {@code @RolesAllowed} appliqué par le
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
    static final String READ_SCOPE = "datasets:read";
    static final String PROTECT_SCOPE = "datasets:protect";
    static final String RETRY_AFTER_SECONDS = "30";
    private static final Pattern CANONICAL_UUID =
            Pattern.compile("[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}");
    private static final System.Logger LOG = System.getLogger(DatasetResource.class.getName());

    @Resource UserTransaction transaction;
    @Resource(lookup = "java:/jdbc/TupleTraceDS") DataSource database;
    @Inject DatasetImportConfiguration imports;
    private final DatasetQueries queries = new DatasetQueries();

    @POST
    @RolesAllowed("perm:datasets:import")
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
            var summary = imports.service().importDataset(transactions(who),
                    who, RequestCorrelation.current(request), contentType, body);
            return Response.status(Response.Status.CREATED).header("Cache-Control", "no-store")
                    .entity(json(summary)).build();
        } catch (BusinessTransactions.Denied denied) {
            return refusal(403);
        } catch (DatasetImportException refused) {
            return refusal(refused.reason());
        }
    }

    /**
     * {@code GET /api/datasets} : les jeux de l'organisation (scope {@code datasets:read}).
     * Aucun paramètre accepté ; chaque élément vaut {@code {id, name, version, rows, status}}.
     */
    @GET
    @RolesAllowed("perm:datasets:read")
    @Produces(MediaType.APPLICATION_JSON)
    public Response list(@Context HttpServletRequest request) {
        var who = identity(request);
        if (!mayUse(who, READ_SCOPE)) {
            return Response.status(Response.Status.FORBIDDEN).build();
        }
        if (request.getQueryString() != null) {
            return refusal(400);
        }
        try {
            return ok(200, queries.list(transactions(who), who.organization()));
        } catch (BusinessTransactions.Denied denied) {
            return refusal(403);
        } catch (Exception unavailable) {
            LOG.log(System.Logger.Level.WARNING, "Liste des jeux indisponible ({0}, correlation {1})",
                    unavailable.getClass().getSimpleName(), RequestCorrelation.current(request));
            return refusal(503);
        }
    }

    /**
     * {@code GET /api/datasets/{id}} : un jeu de l'organisation, avec sa protection éventuelle (scope
     * {@code datasets:read}). Inexistant ou d'une autre organisation : 404 dans les deux cas.
     */
    @GET
    @Path("{id}")
    @RolesAllowed("perm:datasets:read")
    @Produces(MediaType.APPLICATION_JSON)
    public Response item(@Context HttpServletRequest request, @PathParam("id") String id) {
        var who = identity(request);
        if (!mayUse(who, READ_SCOPE)) {
            return Response.status(Response.Status.FORBIDDEN).build();
        }
        if (request.getQueryString() != null) {
            return refusal(400);
        }
        var datasetId = datasetId(id);
        if (datasetId.isEmpty()) {
            return refusal(404);
        }
        try {
            return queries.item(transactions(who), who.organization(), datasetId.get())
                    .map(body -> ok(200, body)).orElseGet(() -> refusal(404));
        } catch (BusinessTransactions.Denied denied) {
            return refusal(403);
        } catch (Exception unavailable) {
            LOG.log(System.Logger.Level.WARNING, "Lecture d''un jeu indisponible ({0}, correlation {1})",
                    unavailable.getClass().getSimpleName(), RequestCorrelation.current(request));
            return refusal(503);
        }
    }

    /**
     * {@code POST /api/datasets/{id}/protect} : protège la version ORIGINAL du jeu (scope
     * {@code datasets:protect}). Corps facultatif : vide, ou JSON {@code {"gamma": n}}. Pas de
     * {@code @Consumes} : un corps vide sans Content-Type est accepté, le service contrôle le type.
     */
    @POST
    @Path("{id}/protect")
    @RolesAllowed("perm:datasets:protect")
    @Produces(MediaType.APPLICATION_JSON)
    public Response protect(@Context HttpServletRequest request, @PathParam("id") String id,
                            @HeaderParam(HttpHeaders.CONTENT_TYPE) String contentType, InputStream body) {
        var who = identity(request);
        if (!mayUse(who, PROTECT_SCOPE)) {
            return Response.status(Response.Status.FORBIDDEN).build();
        }
        if (request.getQueryString() != null) {
            return refusal(400);
        }
        var datasetId = datasetId(id);
        if (datasetId.isEmpty()) {
            return refusal(404);
        }
        var service = new DatasetProtectionService(new ProtectionLedger.Jdbc(), imports.limiter(),
                imports::protectionStorage);
        try {
            var result = service.protect(transactions(who), who, RequestCorrelation.current(request),
                    datasetId.get(), contentType, body);
            return ok(201, DatasetQueries.itemJson(result.summary(),
                    DatasetQueries.protectionJson(result.gamma(), result.quality())));
        } catch (BusinessTransactions.Denied denied) {
            return refusal(403);
        } catch (DatasetProtectionException refused) {
            return refusal(refused.reason().status());
        }
    }

    private static AccessTokens.Identity identity(HttpServletRequest request) {
        return (AccessTokens.Identity) request.getAttribute(AccessTokens.Identity.class.getName());
    }

    private BusinessTransactions transactions(AccessTokens.Identity who) {
        return new JtaBusinessTransactions(transaction, database, who);
    }

    /** Corps JSON écrit par {@link JsonText}, jamais mis en cache. */
    private static Response ok(int status, Object body) {
        return Response.status(status).header("Cache-Control", "no-store").type(MediaType.APPLICATION_JSON_TYPE)
                .entity(JsonText.write(body)).build();
    }

    /** UUID canonique seulement (AccountAuthentication l'exige déjà) ; sinon vide, soit 404. */
    static Optional<UUID> datasetId(String id) {
        if (id == null || !CANONICAL_UUID.matcher(id).matches()) {
            return Optional.empty();
        }
        return Optional.of(UUID.fromString(id));
    }

    /** Défense en profondeur : identité posée par AccountAuthentication, organisation et scope d'import. */
    static boolean mayImport(AccessTokens.Identity who) {
        return mayUse(who, IMPORT_SCOPE);
    }

    /** Identité complète et scope exactement égal à celui de la route. */
    static boolean mayUse(AccessTokens.Identity who, String scope) {
        return who != null && who.organization() != null && who.subject() != null
                && scope.equals(who.oauthScope());
    }

    /** Réponse d'erreur : seulement le code (et Retry-After pour 429/503), le corps vient de ProblemResponses. */
    static Response refusal(DatasetImportException.Reason reason) {
        return refusal(reason.status());
    }

    static Response refusal(int status) {
        var response = Response.status(status).header("Cache-Control", "no-store");
        if (status == 429 || status == 503) {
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
