package tn.supcom.tupletrace.api.investigation;

import tn.supcom.tupletrace.api.dataset.BusinessTransactions;
import tn.supcom.tupletrace.api.dataset.DatasetProtectionService;
import tn.supcom.tupletrace.api.dataset.ImportConfigParser;
import tn.supcom.tupletrace.api.dataset.JsonText;
import tn.supcom.tupletrace.api.dataset.SegmentedAeadStore;
import tn.supcom.tupletrace.api.distribution.RegistrySigner;
import tn.supcom.tupletrace.api.investigation.InvestigationAnalysis.Attribution;
import tn.supcom.tupletrace.api.investigation.InvestigationAnalysis.Detection;
import tn.supcom.tupletrace.api.investigation.InvestigationException.Reason;
import tn.supcom.tupletrace.domain.distribution.RegistryEntry;
import tn.supcom.tupletrace.domain.distribution.jdbc.ValidationRepository.SigningKey;
import tn.supcom.tupletrace.domain.investigation.InvestigationTarget;
import tn.supcom.tupletrace.domain.investigation.IssuedCopy;
import tn.supcom.tupletrace.qim.TupleTraceEngine;
import tn.supcom.tupletrace.qim.detect.CopyIdentification;
import tn.supcom.tupletrace.qim.detect.SealReading;
import tn.supcom.tupletrace.qim.engine.MarkingParameters;
import tn.supcom.tupletrace.qim.ingest.CsvFormat;
import tn.supcom.tupletrace.qim.ingest.CsvLimits;
import tn.supcom.tupletrace.qim.ingest.CsvRejectedException;
import tn.supcom.tupletrace.qim.schema.DatasetSchema;
import tn.supcom.tupletrace.qim.schema.SchemaException;
import tn.supcom.tupletrace.security.AccessTokens;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.time.Clock;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.UUID;
import java.util.function.Supplier;

/**
 * Enquête sur un extrait suspect (BF-INV, SR-INT-10, SR-INT-14, SR-NRP-02/03), synchrone.
 *
 * <ol>
 *   <li>Contrôles : identité complète, corps {@code text/csv} (sinon 415), quota (429).</li>
 *   <li><b>Courte transaction de lecture</b> : le jeu (absent ou autre organisation : 404), ses
 *       protections (aucune : 409), le schéma de chacune, les copies inscrites au registre signé pour
 *       chaque version protégée, la clé REPORT active (absente : 503).</li>
 *   <li><b>Hors transaction</b> : l'extrait est écrit chiffré dans un fichier temporaire (au plus 50 Mio,
 *       sinon 413), son SHA-256 calculé au passage ; puis, pour chaque protection, détection avec la clé de
 *       marquage de cette protection ; correction de Bonferroni entre protections ; si une seule
 *       protection est reconnue, identification parmi ses copies (au plus 30), puis revérification de la
 *       signature Ed25519 de l'entrée du registre de la copie identifiée.</li>
 *   <li>Rapport (ordre de champs fixe), signé avec la clé REPORT puis vérifié.</li>
 *   <li><b>Courte transaction</b> : rôle et permission revérifiés sous verrou ({@code tt.rbac_allowed}), puis
 *       {@code INVESTIGATION_COMPLETED}. Retirés pendant le calcul : {@code ACCESS_DENIED} audité à part, 403,
 *       aucun rapport. L'audit échoue : 503, aucun rapport.</li>
 * </ol>
 * Le fichier temporaire est toujours supprimé. Aucune valeur de l'extrait ne sort du moteur : le rapport ne
 * contient que des comptes, des statistiques et des identifiants.
 */
public final class InvestigationService {
    /** Même borne que le lecteur CSV du moteur. */
    static final long MAX_EXTRACT_BYTES = CsvLimits.MAX_BYTES;
    private static final System.Logger LOG = System.getLogger(InvestigationService.class.getName());

    /** Une protection prête à être testée : son schéma moteur et ses copies inscrites au registre. */
    private record Candidate(InvestigationTarget target, DatasetSchema schema, List<IssuedCopy> copies) {}

    private record Prepared(List<Candidate> candidates, SigningKey reportKey, List<SigningKey> sealKeys) {}

    private final InvestigationStore store;
    private final InvestigationAudit audit;
    private final InvestigationLimiter limiter;
    private final Supplier<InvestigationResources> resources;
    private final Clock clock;

    InvestigationService(InvestigationStore store, InvestigationAudit audit, InvestigationLimiter limiter,
                         Supplier<InvestigationResources> resources, Clock clock) {
        this.store = Objects.requireNonNull(store);
        this.audit = Objects.requireNonNull(audit);
        this.limiter = Objects.requireNonNull(limiter);
        this.resources = Objects.requireNonNull(resources);
        this.clock = Objects.requireNonNull(clock);
    }

    static InvestigationService create(InvestigationAudit audit, InvestigationLimiter limiter,
                                       InvestigationEnvironment environment) {
        return new InvestigationService(InvestigationStore.jdbc(), audit, limiter, environment::resources,
                Clock.systemUTC());
    }

    /**
     * Service complet sur la base (dépôt JDBC, audit réel), ressources lues dans {@code environment} avec les
     * mêmes variables que la production ({@link InvestigationEnvironment}) : pour les tests d'intégration.
     */
    public static InvestigationService fromEnvironment(java.util.function.Function<String, String> environment) {
        var resources = InvestigationEnvironment.build(environment);
        return new InvestigationService(InvestigationStore.jdbc(), new InvestigationAuditTrail(),
                new InvestigationLimiter(), () -> resources, Clock.systemUTC());
    }

    /**
     * Revérifie, au moment de la remise et sur la connexion de la transaction finale, que le jeton présenté est
     * toujours valable : non expiré, clé de signature utilisable, jeton non révoqué, session non révoquée
     * (SR-AUZ-04). En production, {@code AccessTokens.verify} de l'IAM, la même vérification qu'à l'entrée.
     */
    @FunctionalInterface
    public interface Credentials {
        /** {@code false} si le jeton n'est plus valable ; une exception si la vérification est impossible (503). */
        boolean stillValid(java.sql.Connection db) throws Exception;
    }

    /**
     * Enquête sans revérification du jeton à la remise (seuls le rôle et la permission sont revérifiés) : pour
     * les tests et les outils qui n'ont pas de jeton. La ressource REST utilise toujours la variante avec
     * {@link Credentials}.
     */
    public SignedReport investigate(BusinessTransactions transactions, AccessTokens.Identity who, UUID correlation,
                                    UUID datasetId, String contentType, InputStream body) {
        return investigate(transactions, who, correlation, datasetId, contentType, body, db -> true);
    }

    public SignedReport investigate(BusinessTransactions transactions, AccessTokens.Identity who, UUID correlation,
                                    UUID datasetId, String contentType, InputStream body, Credentials credentials) {
        Objects.requireNonNull(credentials, "vérification du jeton");
        Objects.requireNonNull(who, "identité");
        Objects.requireNonNull(who.organization(), "organisation");
        Objects.requireNonNull(who.subject(), "acteur");
        Objects.requireNonNull(correlation, "corrélation");
        Objects.requireNonNull(datasetId, "jeu");
        Objects.requireNonNull(body, "corps");
        if (!isCsv(contentType)) {
            throw new InvestigationException(Reason.UNSUPPORTED_MEDIA_TYPE, "corps text/csv attendu");
        }
        try (var permit = limiter.acquire(who.subject())) {
            var prepared = read(transactions, who.organization(), datasetId);
            InvestigationResources available = resources.get();
            UUID investigationId = UUID.randomUUID();
            ExtractSpool spool;
            try {
                spool = ExtractSpool.write(available.spoolStore(),
                        new SegmentedAeadStore.ObjectId(who.organization(), datasetId, investigationId), body,
                        MAX_EXTRACT_BYTES);
            } catch (IOException | GeneralSecurityException unavailable) {
                throw new InvestigationException(Reason.UNAVAILABLE, "stockage de l'extrait impossible", unavailable);
            }
            try {
                return analyse(transactions, who, correlation, datasetId, investigationId, prepared, available, spool,
                        credentials);
            } finally {
                try {
                    spool.close();
                } catch (IOException ignored) {
                    LOG.log(System.Logger.Level.ERROR, "Extrait temporaire non supprimé : {0}", spool.file().getFileName());
                }
            }
        }
    }

    private Prepared read(BusinessTransactions transactions, UUID organization, UUID datasetId) {
        return run(transactions, "lecture avant enquête", db -> {
            if (!store.datasetExists(db, organization, datasetId)) {
                throw new InvestigationException(Reason.NOT_FOUND, "jeu absent");
            }
            var protections = store.protections(db, organization, datasetId, InvestigationAnalysis.MAX_PROTECTIONS);
            if (protections.isEmpty()) {
                throw new InvestigationException(Reason.NOT_PROTECTED, "jeu jamais protégé");
            }
            var candidates = new ArrayList<Candidate>();
            for (var target : protections) {
                if (!DatasetProtectionService.KNOWN_SCHEME_VERSIONS.contains(target.schemeVersion())) {
                    throw integrity("algorithme de marquage inconnu", null);
                }
                var definition = store.schema(db, organization, datasetId, target.schemaVersion())
                        .orElseThrow(() -> integrity("schéma de la version protégée absent", null));
                DatasetSchema schema;
                try {
                    schema = ImportConfigParser.toQimSchema(definition, datasetId);
                } catch (SchemaException refused) {
                    throw integrity("schéma enregistré refusé", refused);
                }
                var copies = store.issuedCopies(db, organization, datasetId, target.protectedVersionId(),
                        CopyIdentification.MAX_CANDIDATES + 1);
                candidates.add(new Candidate(target, schema, copies));
            }
            var key = store.reportKey(db, organization)
                    .orElseThrow(() -> new InvestigationException(Reason.UNAVAILABLE, "aucune clé REPORT active"));
            return new Prepared(List.copyOf(candidates), key, store.sealKeys(db, organization));
        });
    }

    private SignedReport analyse(BusinessTransactions transactions, AccessTokens.Identity who, UUID correlation,
                                 UUID datasetId, UUID investigationId, Prepared prepared,
                                 InvestigationResources available, ExtractSpool spool, Credentials credentials) {
        try {
            int comparisons = prepared.candidates().size();
            var detections = new ArrayList<Detection>();
            for (var candidate : prepared.candidates()) {
                var engine = engine(candidate);
                try (var key = available.markingKey(candidate.target()); var extract = spool.open()) {
                    var result = engine.detect(extract, key);
                    detections.add(new Detection(candidate.target(), result,
                            InvestigationAnalysis.significant(result, comparisons)));
                }
            }
            var recognized = InvestigationAnalysis.recognized(detections);
            Attribution attribution = null;
            SealCheck seal = null;
            if (recognized.size() == 1) {
                var target = recognized.getFirst().target();
                var candidate = prepared.candidates().stream().filter(c -> c.target().equals(target)).findFirst()
                        .orElseThrow();
                attribution = attribute(who.organization(), candidate, available, spool);
                seal = checkSeal(candidate, prepared.sealKeys(), available, spool);
            }
            var outcome = InvestigationAnalysis.conclude(detections, attribution);
            var report = InvestigationReport.build(investigationId, who.organization(), datasetId, who.subject(),
                    clock.instant(), spool.sha256(), spool.bytes(), detections, attribution, seal, outcome);
            byte[] bytes = JsonText.write(report).getBytes(StandardCharsets.UTF_8);
            var signer = available.reportSigner(prepared.reportKey());
            byte[] signature = signer.sign(bytes);
            // Remise (SR-AUZ-04) : tout est revérifié dans la transaction qui écrit l'audit, juste avant le commit.
            // 1. rôle et permission, verrouillés avec le compte (une révocation de session concurrente attend) ;
            // 2. le jeton lui-même : expiration, clé, révocation du jeton et de la session ;
            // 3. seulement alors l'audit de l'enquête terminée.
            Reason refused = run(transactions, "audit d'une enquête", db -> {
                if (!store.investigationAllowed(db, who.subject(), who.organization())) {
                    return Reason.FORBIDDEN;
                }
                if (!credentials.stillValid(db)) {
                    return Reason.UNAUTHORIZED;
                }
                audit.record(db, who, InvestigationAudit.Outcome.COMPLETED, datasetId, correlation);
                return null;
            });
            if (refused != null) {
                run(transactions, "audit d'un refus d'enquête", db -> {
                    audit.record(db, who, InvestigationAudit.Outcome.DENIED, datasetId, correlation);
                    return null;
                });
                throw new InvestigationException(refused, refused == Reason.FORBIDDEN
                        ? "permission retirée pendant l'enquête" : "jeton ou session expiré ou révoqué pendant l'enquête");
            }
            LOG.log(System.Logger.Level.INFO, "Enquête {0} sur le jeu {1} : {2}", investigationId, datasetId,
                    outcome.conclusion());
            return new SignedReport(investigationId, report, bytes, signature, signer.keyId());
        } catch (CsvRejectedException refused) {
            throw new InvestigationException(Reason.UNPROCESSABLE, "extrait refusé : " + refused.code(), refused);
        } catch (SegmentedAeadStore.CorruptedContentException corrupted) {
            throw integrity("extrait temporaire altéré", corrupted);
        } catch (IOException | GeneralSecurityException unavailable) {
            throw new InvestigationException(Reason.UNAVAILABLE, "clés ou stockage indisponibles", unavailable);
        }
    }

    /**
     * Sceau caché de la protection reconnue (BF-STG-02) : lu seulement si cette protection en porte un
     * (scheme_version 2), puis vérifié avec le certificat de la clé SEAL qui l'a signé.
     */
    private static SealCheck checkSeal(Candidate candidate, List<SigningKey> sealKeys, InvestigationResources available,
                                       ExtractSpool spool) throws IOException, GeneralSecurityException {
        var target = candidate.target();
        if (target.schemeVersion() != DatasetProtectionService.SCHEME_VERSION_WITH_SEAL) {
            return SealCheck.notExpected(target);
        }
        SealReading reading;
        try (var key = available.markingKey(target); var extract = spool.open()) {
            reading = engine(candidate).readSeal(extract, key);
        }
        var check = SealCheck.of(target, reading, sealKeys, available::sealPublicKey);
        if (check.fields() != null && !check.consistent()) {
            LOG.log(System.Logger.Level.WARNING, "Sceau retrouvé mais incohérent pour la protection {0}",
                    target.protectionId());
        }
        return check;
    }

    /** Identification parmi les copies inscrites au registre, puis revérification de l'entrée identifiée. */
    private Attribution attribute(UUID organization, Candidate candidate, InvestigationResources available,
                                  ExtractSpool spool) throws IOException, GeneralSecurityException {
        var copies = candidate.copies();
        if (copies.isEmpty()) {
            return new Attribution(candidate.target(), copies, null, "NO_COPY_ISSUED", null, false);
        }
        if (copies.size() > CopyIdentification.MAX_CANDIDATES) {
            return new Attribution(candidate.target(), copies, null, "TOO_MANY_CANDIDATES", null, false);
        }
        var ids = copies.stream().map(IssuedCopy::copyId).toList();
        CopyIdentification identification;
        try (var key = available.markingKey(candidate.target()); var extract = spool.open()) {
            identification = engine(candidate).identify(extract, key, ids);
        }
        if (identification.verdict() != CopyIdentification.Verdict.IDENTIFIEE) {
            return new Attribution(candidate.target(), copies, identification, null, null, false);
        }
        var copy = copies.stream().filter(c -> c.copyId().equals(identification.copyId())).findFirst().orElseThrow();
        return new Attribution(candidate.target(), copies, identification, null, copy,
                registryVerified(organization, copy, available));
    }

    /** La signature de l'entrée COPY_ISSUED, revérifiée avec le certificat de la clé REGISTRY qui l'a faite. */
    private static boolean registryVerified(UUID organization, IssuedCopy copy, InvestigationResources available)
            throws IOException, GeneralSecurityException {
        if (copy.signature() == null || copy.signingKeyAlias() == null) {
            LOG.log(System.Logger.Level.ERROR, "Entrée {0} du registre sans signature", copy.sequenceNo());
            return false;
        }
        var publicKey = available.registryPublicKey(copy.signingKeyAlias());
        boolean verified = RegistrySigner.verify(publicKey,
                new RegistryEntry(organization, copy.sequenceNo(), copy.entryHash()), copy.signature());
        if (!verified) {
            LOG.log(System.Logger.Level.ERROR, "Signature invalide pour l''entrée {0} du registre", copy.sequenceNo());
        }
        return verified;
    }

    private static TupleTraceEngine engine(Candidate candidate) {
        return new TupleTraceEngine(candidate.schema(), CsvFormat.COMMA_DOT, CsvLimits.DEFAULT,
                new MarkingParameters(candidate.target().gamma()));
    }

    /** {@code text/csv}, avec ou sans paramètres (charset...). */
    static boolean isCsv(String contentType) {
        if (contentType == null) {
            return false;
        }
        int semicolon = contentType.indexOf(';');
        String type = (semicolon < 0 ? contentType : contentType.substring(0, semicolon)).strip();
        return "text/csv".equals(type.toLowerCase(Locale.ROOT));
    }

    private static InvestigationException integrity(String detail, Throwable cause) {
        LOG.log(System.Logger.Level.ERROR, "Enquête : incohérence d''intégrité : {0}", detail);
        return new InvestigationException(Reason.UNAVAILABLE, detail + " (intégrité)", cause);
    }

    /** Transaction courte ; tout échec qui n'est pas déjà un refus devient 503, sans détail vers le client. */
    private static <T> T run(BusinessTransactions transactions, String what, BusinessTransactions.Work<T> work) {
        try {
            return transactions.run(work);
        } catch (InvestigationException refused) {
            throw refused;
        } catch (Exception unavailable) {
            throw new InvestigationException(Reason.UNAVAILABLE, what, unavailable);
        }
    }
}
