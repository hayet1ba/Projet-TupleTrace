package tn.supcom.tupletrace.api.dataset;

import tn.supcom.tupletrace.api.AuditTrail;
import tn.supcom.tupletrace.api.dataset.BusinessTransactions.OutcomeUnknownException;
import tn.supcom.tupletrace.api.dataset.DatasetProtectionException.Reason;
import tn.supcom.tupletrace.domain.dataset.Dataset;
import tn.supcom.tupletrace.domain.dataset.DatasetSchemaDefinition;
import tn.supcom.tupletrace.domain.dataset.DatasetStatus;
import tn.supcom.tupletrace.domain.dataset.DatasetSummary;
import tn.supcom.tupletrace.domain.dataset.NewDatasetProtection;
import tn.supcom.tupletrace.domain.dataset.NewDatasetVersion;
import tn.supcom.tupletrace.domain.dataset.Sha256Digest;
import tn.supcom.tupletrace.domain.dataset.VersionKind;
import tn.supcom.tupletrace.domain.distribution.jdbc.ValidationRepository.SigningKey;
import tn.supcom.tupletrace.qim.TupleTraceEngine;
import tn.supcom.tupletrace.qim.engine.MarkingRefusedException;
import tn.supcom.tupletrace.qim.engine.QualityReport;
import tn.supcom.tupletrace.qim.ingest.CsvFormat;
import tn.supcom.tupletrace.qim.ingest.CsvLimits;
import tn.supcom.tupletrace.qim.ingest.CsvRejectedException;
import tn.supcom.tupletrace.qim.schema.DatasetSchema;
import tn.supcom.tupletrace.qim.schema.SchemaException;
import tn.supcom.tupletrace.security.AccessTokens;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.channels.Channels;
import java.nio.channels.FileChannel;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.DigestOutputStream;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.EnumSet;
import java.util.HexFormat;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Supplier;

/**
 * Protection d'un jeu : la version ORIGINAL est marquée par le moteur qim et la copie marquée est
 * enregistrée comme version PROTECTED.
 *
 * <ol>
 *   <li><b>Avant tout accès au stockage</b> : paramètres (corps de 1 Kio au plus), créneau du
 *       limiteur partagé avec l'import, puis courte lecture en base. Jeu absent ou d'une autre
 *       organisation : 404 (même réponse, anti-IDOR) ; déjà protégé ou en échec : 409.</li>
 *   <li><b>Hors transaction</b> (traitement lourd) : la source est déchiffrée en flux à chaque passe
 *       du moteur (aucun clair sur disque) ; la copie est chiffrée (AES-256-GCM, clé HKDF liée à
 *       organisation / jeu / nouvelle version) dans un fichier temporaire de TT_DATASET_DIR, puis
 *       publiée. Le SHA-256 lu par le moteur doit être égal au content_sha256 de la base, et le
 *       nombre de lignes au row_count : sinon échec fermé (503).</li>
 *   <li><b>Une transaction courte</b> : statut IMPORTED → PROTECTED (conditionnel, verrou de ligne :
 *       une protection concurrente obtient 409), version PROTECTED, ligne tt.dataset_protection,
 *       {@code DATASET_PROTECTED}. Tout ou rien.</li>
 *   <li><b>Sceau caché</b> (BF-STG-01) : si l'organisation a une clé SEAL active, son contenu (cahier des
 *       charges §6.3, {@link SealContent}) est signé hors transaction et confié au moteur, qui le chiffre et
 *       l'insère si le jeu est assez grand. Sans clé SEAL, ou si la capacité ne suffit pas, le jeu est protégé
 *       sans sceau ; l'état du sceau est dans {@code quality.seal}. Une clé SEAL déclarée mais illisible :
 *       503. {@code scheme_version} vaut 2 si le sceau est inséré, 1 sinon (algorithme d'avant le sceau).</li>
 *   <li><b>Refus 4xx</b> : {@code DATASET_PROTECTION_REFUSED} dans sa propre transaction. Pour un
 *       refus déterministe du moteur seulement, le jeu passe à FAILED dans cette même transaction.</li>
 * </ol>
 */
public final class DatasetProtectionService {
    /** Algorithme de marquage sans sceau (couche SEAL intacte), tt.dataset_protection.scheme_version. */
    static final int SCHEME_VERSION = 1;
    /** Même algorithme, plus le sceau caché dans la couche SEAL. */
    public static final int SCHEME_VERSION_WITH_SEAL = 2;
    /** Versions d'algorithme que la validation et l'enquête savent relire. */
    public static final Set<Integer> KNOWN_SCHEME_VERSIONS = Set.of(SCHEME_VERSION, SCHEME_VERSION_WITH_SEAL);

    /** Refus du moteur qui ne dépendent que du contenu et du schéma : réessayer donnerait le même refus. */
    public static final Set<MarkingRefusedException.Code> DETERMINISTIC = EnumSet.of(
            MarkingRefusedException.Code.NO_ELIGIBLE_COLUMN, MarkingRefusedException.Code.PRECISION_EXCEEDED,
            MarkingRefusedException.Code.TOLERANCE_EXCEEDED, MarkingRefusedException.Code.TYPE_MISMATCH,
            MarkingRefusedException.Code.SCHEMA_MISMATCH);

    private static final System.Logger LOG = System.getLogger(DatasetProtectionService.class.getName());

    /** Résultat renvoyé au client : jamais de nom de fichier, d'empreinte ni de numéro de clé. */
    public record ProtectionResult(DatasetSummary summary, int gamma, Map<String, Object> quality) {}

    private record Source(Dataset dataset, NewDatasetVersion version, DatasetSchemaDefinition schema,
                          Optional<SigningKey> sealKey) {}

    private record Written(Sha256Digest copyDigest, int storageKeyVersion, int markingKeyVersion,
                           byte[] sourceSha256, QualityReport quality, TupleTraceEngine.SealOutcome seal) {}

    private final ProtectionLedger ledger;
    private final ImportLimiter limiter;
    private final Supplier<ProtectionStorage> storage;

    /**
     * @param storage fourni à la demande, après la lecture en base : une configuration absente
     *                (variables, magasins de clés) donne 503 sur cette route, jamais avant le 404
     */
    DatasetProtectionService(ProtectionLedger ledger, ImportLimiter limiter, Supplier<ProtectionStorage> storage) {
        this.ledger = Objects.requireNonNull(ledger);
        this.limiter = Objects.requireNonNull(limiter);
        this.storage = Objects.requireNonNull(storage);
    }

    /**
     * @param who         identité validée par AccountAuthentication (organisation + auteur)
     * @param correlation identifiant de la requête, repris dans l'audit
     * @param datasetId   identifiant du jeu, pris dans l'URL
     * @throws DatasetProtectionException refus, avec son motif (et donc son code HTTP)
     */
    public ProtectionResult protect(BusinessTransactions transactions, AccessTokens.Identity who, UUID correlation,
                                    UUID datasetId, String contentType, InputStream body) {
        Objects.requireNonNull(transactions);
        Objects.requireNonNull(who, "identité");
        Objects.requireNonNull(who.organization(), "organisation");
        Objects.requireNonNull(who.subject(), "auteur");
        Objects.requireNonNull(correlation, "corrélation");
        Objects.requireNonNull(datasetId, "jeu");
        var target = new AtomicReference<UUID>(); // posé seulement si le jeu appartient à l'organisation
        try {
            var parameters = ProtectionParameters.read(contentType, body);
            try (var permit = acquire(who.organization())) {
                var source = lookup(transactions, who.organization(), datasetId, target);
                return protectWithin(transactions, who, correlation, source, parameters);
            }
        } catch (DatasetProtectionException refused) {
            log(refused, correlation);
            if (refused.reason().clientRejection()) {
                auditRefusal(transactions, who, correlation, target.get(), refused.reason() == Reason.MARKING_REFUSED);
            }
            throw refused;
        }
    }

    private ImportLimiter.Permit acquire(UUID organization) {
        try {
            return limiter.acquire(organization);
        } catch (DatasetImportException full) {
            var reason = full.reason() == DatasetImportException.Reason.BUSY ? Reason.BUSY : Reason.CAPACITY;
            throw new DatasetProtectionException(reason, full.detail());
        }
    }

    /** Courte lecture : le jeu (filtré par organisation), sa version source et son schéma. */
    private Source lookup(BusinessTransactions transactions, UUID organization, UUID datasetId,
                          AtomicReference<UUID> target) {
        try {
            return transactions.run(db -> {
                var dataset = ledger.dataset(db, organization, datasetId).orElseThrow(
                        () -> new DatasetProtectionException(Reason.NOT_FOUND, "jeu absent de l'organisation"));
                target.set(dataset.id());
                if (dataset.status() != DatasetStatus.IMPORTED) {
                    throw new DatasetProtectionException(Reason.ALREADY_PROTECTED, "statut " + dataset.status());
                }
                var version = ledger.latestVersion(db, organization, datasetId).orElseThrow(
                        () -> new DatasetProtectionException(Reason.INTEGRITY, "jeu sans version"));
                if (version.content().kind() != VersionKind.ORIGINAL) {
                    throw new DatasetProtectionException(Reason.INTEGRITY, "dernière version non ORIGINAL");
                }
                var schema = ledger.schema(db, organization, datasetId, version.content().schemaVersion())
                        .orElseThrow(() -> new DatasetProtectionException(Reason.INTEGRITY, "schéma absent"));
                return new Source(dataset, version.content(), schema, ledger.sealKey(db, organization));
            });
        } catch (DatasetProtectionException refused) {
            throw refused;
        } catch (BusinessTransactions.Denied denied) {
            throw denied;
        } catch (Exception unavailable) {
            throw new DatasetProtectionException(Reason.UNAVAILABLE, "lecture en base", unavailable);
        }
    }

    private ProtectionResult protectWithin(BusinessTransactions transactions, AccessTokens.Identity who,
                                           UUID correlation, Source source, ProtectionParameters parameters) {
        ProtectionStorage files;
        try {
            files = storage.get();
        } catch (RuntimeException unavailable) {
            throw new DatasetProtectionException(Reason.UNAVAILABLE, "configuration du stockage", unavailable);
        }
        UUID organization = who.organization();
        var dataset = source.dataset();
        var original = source.version();
        UUID protectedId = UUID.randomUUID();
        UUID storageId = UUID.randomUUID();

        DatasetSchema schema;
        try {
            schema = ImportConfigParser.toQimSchema(source.schema(), dataset.id());
        } catch (SchemaException refused) {
            throw new DatasetProtectionException(Reason.INTEGRITY, "schéma enregistré refusé : " + refused.code());
        }
        var engine = new TupleTraceEngine(schema, CsvFormat.COMMA_DOT, CsvLimits.DEFAULT, parameters.marking());
        byte[] sealContent = source.sealKey().isEmpty() ? null
                : sealContent(files, source.sealKey().get(), dataset.id(), organization, original);

        Path temporary = null;
        Path published = null;
        boolean keepPublished = false;
        try {
            temporary = storage(files.store()::newTemporaryFile);
            var written = writeProtected(files, engine, temporary, original,
                    new SegmentedAeadStore.ObjectId(organization, dataset.id(), protectedId), sealContent);
            if (!MessageDigest.isEqual(written.sourceSha256(), original.contentSha256().bytes())) {
                throw new DatasetProtectionException(Reason.INTEGRITY, "empreinte de la source différente de la base");
            }
            if (written.quality().tuples() != original.rowCount()) {
                throw new DatasetProtectionException(Reason.INTEGRITY, "nombre de lignes différent de la base");
            }
            final Path temp = temporary;
            published = storage(() -> files.store().publish(temp, storageId + ".ttseg"));
            temporary = null;

            var quality = QualityReportJson.of(written.quality());
            quality.put("seal", sealJson(written.seal(), source.sealKey()));
            boolean sealed = written.seal().status() == TupleTraceEngine.SealOutcome.Status.EMBEDDED;
            var version = new NewDatasetVersion(protectedId, organization, dataset.id(), original.versionNo() + 1,
                    original.schemaVersion(), VersionKind.PROTECTED, original.id(), original.rowCount(),
                    written.copyDigest(), storageId, written.storageKeyVersion(), SegmentedAeadStore.FORMAT_VERSION,
                    who.subject());
            var protection = new NewDatasetProtection(UUID.randomUUID(), organization, dataset.id(), original.id(),
                    protectedId, sealed ? SCHEME_VERSION_WITH_SEAL : SCHEME_VERSION, written.markingKeyVersion(),
                    parameters.gamma(),
                    original.contentSha256(), QualityReportJson.text(quality), who.subject());
            try {
                transactions.run(db -> {
                    // En premier : c'est cette mise à jour qui verrouille la ligne du jeu.
                    if (!ledger.changeStatus(db, organization, dataset.id(), DatasetStatus.IMPORTED,
                            DatasetStatus.PROTECTED)) {
                        throw new DatasetProtectionException(Reason.ALREADY_PROTECTED, "protégé entre-temps");
                    }
                    ledger.insertVersion(db, version);
                    ledger.insertProtection(db, protection);
                    ledger.audit(db, who, AuditTrail.Event.DATASET_PROTECTED, dataset.id(), correlation);
                    return null;
                });
            } catch (DatasetProtectionException refused) {
                throw refused;
            } catch (OutcomeUnknownException uncertain) {
                keepPublished = true; // la base peut référencer le fichier : on ne le supprime pas
                throw new DatasetProtectionException(Reason.UNAVAILABLE, "issue de transaction inconnue", uncertain);
            } catch (BusinessTransactions.Denied denied) {
                throw denied;
            } catch (Exception failed) {
                throw new DatasetProtectionException(Reason.UNAVAILABLE, "enregistrement en base", failed);
            }
            keepPublished = true;
            var saved = new Dataset(dataset.id(), organization, dataset.name(), DatasetStatus.PROTECTED,
                    dataset.createdBy(), dataset.createdAt());
            return new ProtectionResult(new DatasetSummary(saved, version.versionNo(), version.rowCount()),
                    parameters.gamma(), quality);
        } finally {
            SegmentedAeadStore.deleteQuietly(temporary);
            if (!keepPublished) {
                SegmentedAeadStore.deleteQuietly(published);
            }
        }
    }

    /**
     * Contenu signé du sceau, préparé avant le marquage. La clé privée n'est gardée que le temps de signer ;
     * une clé SEAL déclarée mais illisible (fichier, mot de passe, type) donne 503 : jamais de sceau
     * silencieusement absent quand l'organisation en attend un.
     */
    private static byte[] sealContent(ProtectionStorage files, SigningKey key, UUID datasetId, UUID organization,
                                      NewDatasetVersion original) {
        try {
            var pair = files.seals().open(key.storeAlias());
            return SealContent.build(datasetId, organization, original.contentSha256().bytes(), Instant.now(),
                    key.keyId(), pair.privateKey(), pair.publicKey());
        } catch (IOException | GeneralSecurityException | RuntimeException unavailable) {
            throw new DatasetProtectionException(Reason.UNAVAILABLE, "clé SEAL indisponible", unavailable);
        }
    }

    /** État du sceau pour le rapport de qualité (enregistré et renvoyé) ; jamais de clé ni de contenu. */
    static Map<String, Object> sealJson(TupleTraceEngine.SealOutcome outcome, Optional<SigningKey> key) {
        var seal = new LinkedHashMap<String, Object>();
        if (key.isEmpty()) {
            seal.put("status", "NO_SEAL_KEY");
            return seal;
        }
        seal.put("status", outcome.status().name());
        seal.put("keyId", outcome.status() == TupleTraceEngine.SealOutcome.Status.EMBEDDED
                ? key.get().keyId().toString() : null);
        seal.put("sealCells", outcome.sealCells());
        seal.put("positionsCovered", outcome.positionsCovered());
        seal.put("worstBlockErasures", outcome.worstBlockErasures());
        return seal;
    }

    /** Marque la source (deux passes) et écrit la copie, chiffrée, dans {@code temporary}. */
    private Written writeProtected(ProtectionStorage files, TupleTraceEngine engine, Path temporary,
                                   NewDatasetVersion original, SegmentedAeadStore.ObjectId protectedObject,
                                   byte[] sealContent) {
        var sourceObject = new SegmentedAeadStore.ObjectId(original.organizationId(), original.datasetId(),
                original.id());
        try (var channel = FileChannel.open(temporary, StandardOpenOption.WRITE, java.nio.file.LinkOption.NOFOLLOW_LINKS);
             var file = Channels.newOutputStream(channel);
             var key = files.marking().current(original.organizationId(), original.datasetId(), original.id())) {
            var sha256 = MessageDigest.getInstance("SHA-256");
            var encrypted = files.store().encrypt(file, protectedObject);
            var copy = new DigestOutputStream(encrypted, sha256);
            var protection = engine.protect(() -> openSource(files, original, sourceObject), key.key(), copy,
                    sealContent);
            copy.flush();
            encrypted.finish();
            channel.force(true);
            return new Written(Sha256Digest.of(sha256.digest()), encrypted.keyVersion(), key.version(),
                    HexFormat.of().parseHex(protection.sourceSha256()), protection.quality(), protection.seal());
        } catch (MarkingRefusedException refused) {
            if (DETERMINISTIC.contains(refused.code())) {
                throw new DatasetProtectionException(Reason.MARKING_REFUSED,
                        "qim : " + refused.code() + " attribut " + refused.attributeId());
            }
            // SOURCE_CHANGED : la source n'avait pas les mêmes octets aux deux passes.
            throw new DatasetProtectionException(Reason.INTEGRITY, "qim : " + refused.code());
        } catch (CsvRejectedException rejected) {
            throw new DatasetProtectionException(Reason.INTEGRITY,
                    "contenu stocké refusé : " + rejected.code() + " ligne " + rejected.lineNumber());
        } catch (SegmentedAeadStore.CorruptedContentException corrupted) {
            throw new DatasetProtectionException(Reason.INTEGRITY, "fichier source altéré", corrupted);
        } catch (IOException | UncheckedIOException | GeneralSecurityException unavailable) {
            throw new DatasetProtectionException(Reason.UNAVAILABLE, "stockage ou clé", unavailable);
        }
    }

    private static InputStream openSource(ProtectionStorage files, NewDatasetVersion original,
                                          SegmentedAeadStore.ObjectId object) throws IOException {
        try {
            return files.sources().open(original.storageRef(), object, original.keyVersion());
        } catch (GeneralSecurityException keys) {
            throw new IOException("clé de stockage indisponible", keys);
        }
    }

    /** Audit du refus ; pour un refus déterministe du moteur, passage à FAILED dans la même transaction. */
    private void auditRefusal(BusinessTransactions transactions, AccessTokens.Identity who, UUID correlation,
                              UUID target, boolean markFailed) {
        try {
            transactions.run(db -> {
                if (markFailed && target != null) {
                    ledger.changeStatus(db, who.organization(), target, DatasetStatus.IMPORTED, DatasetStatus.FAILED);
                }
                ledger.audit(db, who, AuditTrail.Event.DATASET_PROTECTION_REFUSED, target, correlation);
                return null;
            });
        } catch (BusinessTransactions.Denied denied) {
            throw denied;
        } catch (Exception unavailable) {
            // Sans trace d'audit, on ne confirme pas le refus : échec fermé, 503.
            throw new DatasetProtectionException(Reason.UNAVAILABLE, "audit du refus", unavailable);
        }
    }

    /** Motif, précision et corrélation ; jamais une valeur du fichier, une clé ni un message de base. */
    private static void log(DatasetProtectionException refused, UUID correlation) {
        var level = refused.reason() == Reason.INTEGRITY ? System.Logger.Level.ERROR
                : refused.reason().clientRejection() ? System.Logger.Level.INFO : System.Logger.Level.WARNING;
        String cause = refused.getCause() == null ? "" : " (cause " + refused.getCause().getClass().getSimpleName() + ")";
        LOG.log(level, "Protection refusée : {0} {1}{2} (correlation {3})",
                refused.reason(), refused.detail(), cause, correlation);
    }

    @FunctionalInterface
    private interface StorageStep<T> {
        T run() throws IOException;
    }

    private static <T> T storage(StorageStep<T> step) {
        try {
            return step.run();
        } catch (IOException unavailable) {
            throw new DatasetProtectionException(Reason.UNAVAILABLE, "stockage", unavailable);
        }
    }
}
