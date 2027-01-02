package tn.supcom.tupletrace.api.dataset;

import tn.supcom.tupletrace.api.AuditTrail;
import tn.supcom.tupletrace.api.dataset.BusinessTransactions.OutcomeUnknownException;
import tn.supcom.tupletrace.api.dataset.DatasetImportException.Reason;
import tn.supcom.tupletrace.domain.dataset.Dataset;
import tn.supcom.tupletrace.domain.dataset.DatasetSummary;
import tn.supcom.tupletrace.domain.dataset.NewDataset;
import tn.supcom.tupletrace.domain.dataset.NewDatasetVersion;
import tn.supcom.tupletrace.domain.dataset.Sha256Digest;
import tn.supcom.tupletrace.domain.dataset.VersionKind;
import tn.supcom.tupletrace.domain.dataset.jdbc.DatasetRepository;
import tn.supcom.tupletrace.domain.dataset.jdbc.DatasetVersionRepository;
import tn.supcom.tupletrace.qim.export.CsvWriter;
import tn.supcom.tupletrace.qim.ingest.CsvFormat;
import tn.supcom.tupletrace.qim.ingest.CsvLimits;
import tn.supcom.tupletrace.qim.ingest.CsvRejectedException;
import tn.supcom.tupletrace.qim.ingest.CsvStreamReader;
import tn.supcom.tupletrace.qim.schema.DatasetSchema;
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
import java.text.Normalizer;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;

/**
 * Import d'un CSV : de la requête multipart jusqu'au jeu enregistré, chiffré et audité.
 *
 * <ol>
 *   <li><b>Hors transaction</b> (traitement lourd) : lecture en flux de la partie « config » puis
 *       de la partie « file » ; validation par le moteur qim ({@link CsvStreamReader}) ; écriture de la
 *       forme canonique ({@link CsvWriter}, toujours virgule + point) ; SHA-256 de cette forme
 *       canonique ; chiffrement par segments dans un fichier temporaire de {@code TT_DATASET_DIR} ;
 *       publication atomique en {@code <uuid>.ttseg}.</li>
 *   <li><b>Transaction courte</b>, une seule connexion : jeu + schéma + version +
 *       {@code AuditTrail.append(DATASET_IMPORTED)}. Tout est validé ensemble ou rien.</li>
 *   <li><b>Refus</b> : fichier supprimé, puis événement {@code DATASET_IMPORT_REJECTED} dans une
 *       transaction séparée (il n'y a pas de jeu à annuler).</li>
 * </ol>
 *
 * <p>L'organisation et l'auteur viennent toujours de l'identité authentifiée, jamais du client ;
 * les identifiants (jeu, version, fichier) sont tirés par le serveur.
 */
public final class DatasetImportService {
    /** Corps maximal : fichier (limite qim, 50 Mio) + configuration (16 Kio) + 64 Kio d'en-têtes. */
    public static final long MAX_BODY_BYTES = CsvLimits.MAX_BYTES + ImportConfigParser.MAX_CONFIG_BYTES + 64 * 1024;

    // Les navigateurs Windows envoient souvent application/vnd.ms-excel pour un .csv.
    private static final Set<String> FILE_TYPES =
            Set.of("text/csv", "application/vnd.ms-excel", "application/octet-stream", "text/plain");
    private static final Set<String> CONFIG_TYPES = Set.of("text/plain", "application/json");
    private static final System.Logger LOG = System.getLogger(DatasetImportService.class.getName());

    private final SegmentedAeadStore store;
    private final ImportLimiter limiter;
    private final DatasetRepository datasets = new DatasetRepository();
    private final DatasetVersionRepository versions = new DatasetVersionRepository();

    public DatasetImportService(SegmentedAeadStore store, ImportLimiter limiter) {
        this.store = Objects.requireNonNull(store);
        this.limiter = Objects.requireNonNull(limiter);
    }

    /**
     * @param who         identité validée par AccountAuthentication (organisation + auteur)
     * @param correlation identifiant de la requête (X-Correlation-ID), repris dans l'audit
     * @param contentType en-tête Content-Type de la requête
     * @param body        corps brut de la requête
     * @throws DatasetImportException refus, avec son motif (et donc son code HTTP)
     */
    public DatasetSummary importDataset(BusinessTransactions transactions, AccessTokens.Identity who,
                                        UUID correlation, String contentType, InputStream body) {
        Objects.requireNonNull(transactions);
        Objects.requireNonNull(who, "identité");
        Objects.requireNonNull(who.organization(), "organisation");
        Objects.requireNonNull(who.subject(), "auteur");
        Objects.requireNonNull(correlation, "corrélation");
        try (var permit = limiter.acquire(who.organization())) {
            return importWithin(transactions, who, correlation, contentType, body);
        } catch (DatasetImportException refused) {
            LOG.log(System.Logger.Level.INFO, "Import refusé : {0} {1} (correlation {2})",
                    refused.reason(), refused.detail(), correlation);
            if (refused.reason().clientRejection()) {
                auditRejection(transactions, who, correlation);
            }
            throw refused;
        }
    }

    private DatasetSummary importWithin(BusinessTransactions transactions, AccessTokens.Identity who,
                                        UUID correlation, String contentType, InputStream body) {
        UUID organization = who.organization();
        UUID datasetId = UUID.randomUUID();
        UUID versionId = UUID.randomUUID();
        UUID storageId = UUID.randomUUID();

        // 1. Partie « config » : elle doit arriver en premier (contrat D1).
        var multipart = new BoundedMultipartReader(body, contentType, MAX_BODY_BYTES);
        var configPart = multipart.next()
                .orElseThrow(() -> new DatasetImportException(Reason.UNEXPECTED_PART, "aucune partie"));
        if (configPart.name().equals("file")) {
            throw new DatasetImportException(Reason.PARTS_OUT_OF_ORDER, "config doit précéder file");
        }
        if (!configPart.name().equals("config")) {
            throw new DatasetImportException(Reason.UNEXPECTED_PART, "première partie inconnue");
        }
        requireType(configPart, CONFIG_TYPES);
        var config = ImportConfigParser.parse(
                BoundedMultipartReader.readSmall(configPart, ImportConfigParser.MAX_CONFIG_BYTES));
        DatasetSchema schema = config.qimSchema(datasetId);

        // 2. Partie « file ».
        var filePart = multipart.next()
                .orElseThrow(() -> new DatasetImportException(Reason.UNEXPECTED_PART, "partie file absente"));
        if (!filePart.name().equals("file")) {
            throw new DatasetImportException(Reason.UNEXPECTED_PART, "deuxième partie autre que file");
        }
        requireType(filePart, FILE_TYPES);
        String name = datasetName(filePart.filename());

        var object = new SegmentedAeadStore.ObjectId(organization, datasetId, versionId);
        Path temporary = null;
        Path published = null;
        boolean keepPublished = false;
        try {
            temporary = storage(store::newTemporaryFile);
            var written = writeEncrypted(temporary, object, schema, config.format(), filePart.body());
            if (multipart.next().isPresent()) {
                throw new DatasetImportException(Reason.UNEXPECTED_PART, "partie après file");
            }
            final Path temp = temporary;
            published = storage(() -> store.publish(temp, storageId + ".ttseg"));
            temporary = null;

            // 3. Transaction courte : métadonnées + audit, sur la même connexion.
            var dataset = new NewDataset(datasetId, organization, name, who.subject());
            var version = new NewDatasetVersion(versionId, organization, datasetId, 1,
                    config.definition().schemaVersion(), VersionKind.ORIGINAL, null, written.rows(),
                    written.digest(), storageId, written.keyVersion(), SegmentedAeadStore.FORMAT_VERSION,
                    who.subject());
            DatasetSummary summary;
            try {
                summary = transactions.run(db -> {
                    Dataset saved = datasets.insert(db, dataset);
                    datasets.insertSchema(db, organization, datasetId, config.definition());
                    versions.insert(db, version);
                    AuditTrail.append(db, who, AuditTrail.Event.DATASET_IMPORTED, datasetId, correlation);
                    return new DatasetSummary(saved, version.versionNo(), version.rowCount());
                });
            } catch (OutcomeUnknownException uncertain) {
                keepPublished = true; // la base peut référencer le fichier : on ne le supprime pas
                throw new DatasetImportException(Reason.UNAVAILABLE, "issue de transaction inconnue", uncertain);
            } catch (BusinessTransactions.Denied denied) {
                throw denied;
            } catch (Exception failed) {
                throw new DatasetImportException(Reason.UNAVAILABLE, "enregistrement en base", failed);
            }
            keepPublished = true;
            return summary;
        } finally {
            SegmentedAeadStore.deleteQuietly(temporary);
            if (!keepPublished) {
                SegmentedAeadStore.deleteQuietly(published);
            }
        }
    }

    private record Written(long rows, Sha256Digest digest, int keyVersion) {}

    /** Lit le CSV par lots validés et écrit sa forme canonique, chiffrée, dans {@code temporary}. */
    private Written writeEncrypted(Path temporary, SegmentedAeadStore.ObjectId object, DatasetSchema schema,
                                   CsvFormat format, InputStream csv) {
        try (var channel = FileChannel.open(temporary, StandardOpenOption.WRITE, java.nio.file.LinkOption.NOFOLLOW_LINKS);
             var file = Channels.newOutputStream(channel)) {
            var sha256 = MessageDigest.getInstance("SHA-256");
            var encrypted = store.encrypt(file, object);
            var canonical = new CsvWriter(new DigestOutputStream(encrypted, sha256), schema, CsvFormat.COMMA_DOT);
            long rows;
            try {
                rows = new CsvStreamReader(schema, format, CsvLimits.DEFAULT).read(csv, batch -> {
                    try {
                        canonical.writeAll(batch.tuples());
                    } catch (IOException storage) {
                        throw new UncheckedIOException(storage);
                    }
                });
            } catch (CsvRejectedException rejected) {
                Reason reason = switch (rejected.code()) {
                    case FILE_TOO_LARGE, TOO_MANY_LINES -> Reason.TOO_LARGE;
                    default -> Reason.CSV_REJECTED;
                };
                // Code qim et numéro de ligne pour le journal serveur ; jamais la valeur refusée.
                throw new DatasetImportException(reason, rejected.code() + " ligne " + rejected.lineNumber());
            }
            canonical.flush();
            encrypted.finish();
            channel.force(true);
            return new Written(rows, Sha256Digest.of(sha256.digest()), encrypted.keyVersion());
        } catch (IOException | UncheckedIOException | GeneralSecurityException unavailable) {
            throw new DatasetImportException(Reason.UNAVAILABLE, "stockage ou clé", unavailable);
        }
    }

    private void auditRejection(BusinessTransactions transactions, AccessTokens.Identity who, UUID correlation) {
        try {
            transactions.run(db -> {
                AuditTrail.append(db, who, AuditTrail.Event.DATASET_IMPORT_REJECTED, null, correlation);
                return null;
            });
        } catch (BusinessTransactions.Denied denied) {
            throw denied;
        } catch (Exception unavailable) {
            // Sans trace d'audit, on ne confirme pas le refus : échec fermé, 503.
            throw new DatasetImportException(Reason.UNAVAILABLE, "audit du refus", unavailable);
        }
    }

    private static void requireType(BoundedMultipartReader.Part part, Set<String> accepted) {
        if (part.contentType() != null && !accepted.contains(part.contentType())) {
            throw new DatasetImportException(Reason.UNSUPPORTED_PART_TYPE, "partie " + part.name());
        }
    }

    /** Nom du jeu = nom du fichier, sans aucun chemin, normalisé NFC, mêmes règles que la base. */
    static String datasetName(String filename) {
        if (filename == null) {
            throw new DatasetImportException(Reason.INVALID_FILE_NAME, "nom de fichier absent");
        }
        String base = filename.substring(Math.max(filename.lastIndexOf('/'), filename.lastIndexOf('\\')) + 1);
        try {
            return Dataset.requireValidName(Normalizer.normalize(base, Normalizer.Form.NFC));
        } catch (IllegalArgumentException | NullPointerException invalid) {
            throw new DatasetImportException(Reason.INVALID_FILE_NAME, "nom de fichier refusé");
        }
    }

    @FunctionalInterface
    private interface StorageStep<T> {
        T run() throws IOException;
    }

    private static <T> T storage(StorageStep<T> step) {
        try {
            return step.run();
        } catch (IOException unavailable) {
            throw new DatasetImportException(Reason.UNAVAILABLE, "stockage", unavailable);
        }
    }
}
