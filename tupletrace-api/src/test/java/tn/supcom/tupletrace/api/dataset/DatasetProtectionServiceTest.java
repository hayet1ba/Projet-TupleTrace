package tn.supcom.tupletrace.api.dataset;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import tn.supcom.tupletrace.api.AuditTrail;
import tn.supcom.tupletrace.api.dataset.DatasetProtectionException.Reason;
import tn.supcom.tupletrace.domain.dataset.Dataset;
import tn.supcom.tupletrace.domain.dataset.DatasetSchemaDefinition;
import tn.supcom.tupletrace.domain.dataset.DatasetStatus;
import tn.supcom.tupletrace.domain.dataset.DatasetVersion;
import tn.supcom.tupletrace.domain.dataset.NewDatasetProtection;
import tn.supcom.tupletrace.domain.dataset.NewDatasetVersion;
import tn.supcom.tupletrace.domain.dataset.Sha256Digest;
import tn.supcom.tupletrace.domain.dataset.VersionKind;
import tn.supcom.tupletrace.domain.distribution.jdbc.ValidationRepository;
import tn.supcom.tupletrace.security.AccessTokens;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.sql.Connection;
import java.sql.SQLException;
import java.text.MessageFormat;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.logging.Handler;
import java.util.logging.LogRecord;
import java.util.logging.Logger;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Logique du service de protection : base en mémoire ({@link MemoryLedger}), mais stockage chiffré,
 * clés de marquage et moteur qim réels, dans des répertoires temporaires.
 */
class DatasetProtectionServiceTest {
    private static final String JSON = "application/json";
    private static final int ROWS = 400;

    @TempDir Path keyDir;
    @TempDir Path dataDir;

    private final UUID org = UUID.randomUUID();
    private final UUID owner = UUID.randomUUID();
    private final UUID datasetId = UUID.randomUUID();
    private final UUID correlation = UUID.randomUUID();
    private SegmentedAeadStore store;
    private MarkingKeys marking;
    private MemoryLedger ledger;
    private Transactions transactions;
    private byte[] originalCsv;
    private final List<LogRecord> logs = new ArrayList<>();
    private final Handler capture = new Handler() {
        @Override
        public void publish(LogRecord record) {
            synchronized (logs) {
                logs.add(record);
            }
        }

        @Override
        public void flush() {}

        @Override
        public void close() {}
    };

    // ------------------------------------------------------------------ doubles de test

    /** Base en mémoire : un jeu, sa version ORIGINAL et son schéma ; chaque écriture est notée « n° de transaction : opération ». */
    static final class MemoryLedger implements ProtectionLedger {
        Dataset dataset;
        DatasetVersion original;
        DatasetSchemaDefinition schema;
        boolean statusAlreadyChanged;
        int transaction;
        final List<String> operations = new ArrayList<>();
        NewDatasetVersion insertedVersion;
        NewDatasetProtection insertedProtection;
        /** Clé SEAL active de l'organisation ; vide par défaut (protection sans sceau). */
        Optional<ValidationRepository.SigningKey> sealKey = Optional.empty();

        private void note(String operation) {
            operations.add(transaction + ":" + operation);
        }

        @Override
        public Optional<Dataset> dataset(Connection db, UUID organization, UUID id) {
            note("read dataset");
            return Optional.ofNullable(dataset)
                    .filter(d -> d.organizationId().equals(organization) && d.id().equals(id));
        }

        @Override
        public Optional<DatasetVersion> latestVersion(Connection db, UUID organization, UUID id) {
            note("read version");
            return Optional.ofNullable(original);
        }

        @Override
        public Optional<DatasetSchemaDefinition> schema(Connection db, UUID organization, UUID id, int version) {
            note("read schema");
            return Optional.ofNullable(schema).filter(s -> s.schemaVersion() == version);
        }

        @Override
        public boolean changeStatus(Connection db, UUID organization, UUID id, DatasetStatus from, DatasetStatus to) {
            note("status " + from + "->" + to);
            if (statusAlreadyChanged || dataset.status() != from) {
                return false;
            }
            dataset = new Dataset(dataset.id(), dataset.organizationId(), dataset.name(), to, dataset.createdBy(),
                    dataset.createdAt());
            return true;
        }

        @Override
        public void insertVersion(Connection db, NewDatasetVersion version) {
            note("insert version");
            insertedVersion = version;
        }

        @Override
        public void insertProtection(Connection db, NewDatasetProtection protection) {
            note("insert protection");
            insertedProtection = protection;
        }

        @Override
        public void audit(Connection db, AccessTokens.Identity who, AuditTrail.Event event, UUID target,
                          UUID correlation) {
            note("audit " + event + " " + target);
        }

        @Override
        public Optional<ValidationRepository.SigningKey> sealKey(Connection db, UUID organization) {
            note("read seal key");
            return sealKey;
        }
    }

    /** Une « transaction » par appel ; elle est notée commit ou rollback dans le journal de la base. */
    static final class Transactions implements BusinessTransactions {
        private final MemoryLedger ledger;
        boolean failing;

        Transactions(MemoryLedger ledger) {
            this.ledger = ledger;
        }

        @Override
        public <T> T run(Work<T> work) throws Exception {
            ledger.transaction++;
            if (failing) {
                ledger.note("unavailable");
                throw new SQLException("base indisponible (test)", "08006");
            }
            try {
                T result = work.run(null);
                ledger.note("commit");
                return result;
            } catch (Exception failure) {
                ledger.note("rollback");
                throw failure;
            }
        }
    }

    // ------------------------------------------------------------------ préparation

    private static byte[] sha256(byte[] bytes) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(bytes);
    }

    /** Stocke {@code csv} comme version ORIGINAL chiffrée du jeu, avec le schéma {@code config}. */
    private void storeOriginal(String config, byte[] csv, byte[] declaredSha256) throws Exception {
        UUID versionId = UUID.randomUUID();
        UUID storageId = UUID.randomUUID();
        var object = new SegmentedAeadStore.ObjectId(org, datasetId, versionId);
        int keyVersion;
        try (var out = Files.newOutputStream(dataDir.resolve(storageId + ".ttseg"));
             var encrypted = store.encrypt(out, object)) {
            encrypted.write(csv);
            encrypted.finish();
            keyVersion = encrypted.keyVersion();
        }
        ledger.dataset = new Dataset(datasetId, org, "mesures.csv", DatasetStatus.IMPORTED, owner, Instant.EPOCH);
        ledger.schema = ImportConfigParser.parse(config.getBytes(StandardCharsets.UTF_8)).definition();
        ledger.original = new DatasetVersion(new NewDatasetVersion(versionId, org, datasetId, 1, 1,
                VersionKind.ORIGINAL, null, ROWS, Sha256Digest.of(declaredSha256), storageId, keyVersion,
                SegmentedAeadStore.FORMAT_VERSION, owner), Instant.EPOCH);
    }

    @BeforeEach
    void prepare() throws Exception {
        store = new SegmentedAeadStore(dataDir, ImportFixtures.keys(keyDir, 1));
        marking = ImportFixtures.markingKeys(keyDir, 1, 2);
        ledger = new MemoryLedger();
        transactions = new Transactions(ledger);
        originalCsv = new ImportFixtures.GeneratedCsv(ROWS).readAllBytes();
        storeOriginal(ImportFixtures.SENSOR_CONFIG, originalCsv, sha256(originalCsv));
        Logger.getLogger("").addHandler(capture);
    }

    @AfterEach
    void stopCapture() {
        Logger.getLogger("").removeHandler(capture);
    }

    private AccessTokens.Identity who(UUID organization) {
        return new AccessTokens.Identity(owner, UUID.randomUUID(), Instant.now().plusSeconds(300), organization,
                null, "datasets:protect");
    }

    private DatasetProtectionService service(ImportLimiter limiter, ProtectionStorage storage) {
        return new DatasetProtectionService(ledger, limiter, () -> storage);
    }

    private DatasetProtectionService service() {
        return service(new ImportLimiter(4), ProtectionStorage.of(store, marking));
    }

    private DatasetProtectionService.ProtectionResult protect(DatasetProtectionService service, String body) {
        return service.protect(transactions, who(org), correlation, datasetId, JSON,
                new ByteArrayInputStream(body.getBytes(StandardCharsets.UTF_8)));
    }

    private Reason refusal(DatasetProtectionService service, UUID organization, String body) {
        return assertThrows(DatasetProtectionException.class, () -> service.protect(transactions, who(organization),
                correlation, datasetId, JSON, new ByteArrayInputStream(body.getBytes(StandardCharsets.UTF_8))))
                .reason();
    }

    private byte[] decrypt(NewDatasetVersion version) throws Exception {
        try (var in = store.open(version.storageRef(),
                new SegmentedAeadStore.ObjectId(org, datasetId, version.id()), version.keyVersion())) {
            return in.readAllBytes();
        }
    }

    private List<String> storedFiles() throws Exception {
        return ImportFixtures.filesIn(dataDir).stream().map(p -> p.getFileName().toString()).sorted().toList();
    }

    private String logText() {
        synchronized (logs) {
            var text = new StringBuilder();
            for (var record : logs) {
                text.append(record.getParameters() == null ? record.getMessage()
                        : MessageFormat.format(record.getMessage(), record.getParameters())).append('\n');
            }
            return text.toString();
        }
    }

    // ------------------------------------------------------------------ tests

    @Test
    void protectsThenRecordsVersionProtectionStatusAndAuditInOneTransaction() throws Exception {
        var before = storedFiles();
        var result = protect(service(), "{\"gamma\": 7}");

        assertEquals(DatasetStatus.PROTECTED, result.summary().dataset().status());
        assertEquals(2, result.summary().latestVersion());
        assertEquals(ROWS, result.summary().rowCount());
        assertEquals(7, result.gamma());
        var original = ledger.original.content();
        assertEquals(List.of("1:read dataset", "1:read version", "1:read schema", "1:read seal key", "1:commit",
                "2:status IMPORTED->PROTECTED", "2:insert version", "2:insert protection",
                "2:audit DATASET_PROTECTED " + datasetId, "2:commit"), ledger.operations);

        var version = ledger.insertedVersion;
        assertEquals(VersionKind.PROTECTED, version.kind());
        assertEquals(original.id(), version.parentVersionId());
        assertEquals(original.schemaVersion(), version.schemaVersion());
        assertEquals(original.rowCount(), version.rowCount());
        assertEquals(2, version.versionNo());
        assertEquals(owner, version.createdBy());

        var protection = ledger.insertedProtection;
        assertEquals(1, protection.schemeVersion(), "écrit explicitement par le service");
        assertEquals(2, protection.markingKeyVersion(), "clé courante = plus grand alias");
        assertEquals(7, protection.gamma());
        assertEquals(original.contentSha256(), protection.sourceSha256());
        assertEquals(original.id(), protection.sourceVersionId());
        assertEquals(version.id(), protection.protectedVersionId());
        for (var key : QualityReportJson.FORBIDDEN_KEYS) {
            assertFalse(protection.qualityReport().contains(key), key);
            assertFalse(JsonText.write(result.quality()).contains(key), key);
        }

        // La copie est chiffrée sous son propre objet, a le même nombre de lignes, et diffère de l'original.
        byte[] copy = decrypt(version);
        assertArrayEquals(sha256(copy), version.contentSha256().bytes());
        assertEquals(originalCsv.length > 0, copy.length > 0);
        assertEquals(new String(originalCsv, StandardCharsets.US_ASCII).lines().count(),
                new String(copy, StandardCharsets.US_ASCII).lines().count());
        assertFalse(java.util.Arrays.equals(originalCsv, copy), "des cellules ont été marquées");
        var after = new ArrayList<>(before);
        after.add(version.storageRef());
        assertEquals(after.stream().sorted().toList(), storedFiles(), "aucun fichier temporaire ne reste");
    }

    @Test
    void theMarkingKeyIsReproducibleFromTheRecordedIdentifiers() throws Exception {
        protect(service(), "{}");
        byte[] first = decrypt(ledger.insertedVersion);
        // Même jeu, même source, même numéro de clé : la même copie, comme le permettra la détection.
        ledger.dataset = new Dataset(datasetId, org, "mesures.csv", DatasetStatus.IMPORTED, owner, Instant.EPOCH);
        protect(service(), "{}");
        assertArrayEquals(first, decrypt(ledger.insertedVersion));
    }

    @Test
    void anUnknownOrForeignDatasetIs404BeforeAnyStorageAccess() throws Exception {
        var noStorage = new DatasetProtectionService(ledger, new ImportLimiter(4), () -> {
            throw new DatasetImportException(DatasetImportException.Reason.UNAVAILABLE, "TT_DATASET_DIR absente");
        });
        var foreign = UUID.randomUUID();
        assertEquals(Reason.NOT_FOUND, refusal(noStorage, foreign, ""));
        assertEquals(List.of("1:read dataset", "1:rollback", "2:audit DATASET_PROTECTION_REFUSED null", "2:commit"),
                ledger.operations, "audité sans cible : jamais l'identifiant d'un jeu d'une autre organisation");

        ledger.operations.clear();
        ledger.dataset = null;
        assertEquals(Reason.NOT_FOUND, refusal(noStorage, org, ""));
        assertEquals(404, Reason.NOT_FOUND.status());
        assertNull(ledger.insertedVersion);
    }

    @Test
    void aProtectedOrFailedDatasetIs409AndKeepsItsStatus() {
        for (var status : new DatasetStatus[] {DatasetStatus.PROTECTED, DatasetStatus.FAILED}) {
            ledger.operations.clear();
            ledger.dataset = new Dataset(datasetId, org, "mesures.csv", status, owner, Instant.EPOCH);
            assertEquals(Reason.ALREADY_PROTECTED, refusal(service(), org, "{}"));
            assertTrue(ledger.operations.contains(ledger.transaction + ":audit DATASET_PROTECTION_REFUSED " + datasetId));
            assertFalse(ledger.operations.stream().anyMatch(o -> o.contains("status")), status.name());
            assertEquals(status, ledger.dataset.status());
        }
        assertEquals(409, Reason.ALREADY_PROTECTED.status());
    }

    @Test
    void aConcurrentProtectionLosesWith409AndLeavesNoFile() throws Exception {
        var before = storedFiles();
        ledger.statusAlreadyChanged = true; // l'autre protection a validé pendant le marquage
        assertEquals(Reason.ALREADY_PROTECTED, refusal(service(), org, "{}"));
        assertEquals(List.of("2:status IMPORTED->PROTECTED", "2:rollback"),
                ledger.operations.stream().filter(o -> o.startsWith("2:")).toList(), "rien d'autre n'est écrit");
        assertTrue(ledger.operations.contains("3:audit DATASET_PROTECTION_REFUSED " + datasetId));
        assertFalse(ledger.operations.stream().anyMatch(o -> o.contains("FAILED")));
        assertEquals(before, storedFiles(), "copie publiée puis supprimée");
    }

    @Test
    void aDeterministicEngineRefusalMarksTheDatasetFailedInTheAuditTransaction() throws Exception {
        String noEligible = ImportFixtures.SENSOR_CONFIG.replace(
                "\"role\": \"ELIGIBLE\", \"tolerance\": 0.05, \"step\": 0.01", "\"role\": \"INTERDIT\"");
        ledger = new MemoryLedger();
        transactions = new Transactions(ledger);
        storeOriginal(noEligible, originalCsv, sha256(originalCsv));
        var before = storedFiles();

        assertEquals(Reason.MARKING_REFUSED, refusal(service(), org, "{}"));
        assertEquals(List.of("2:status IMPORTED->FAILED", "2:audit DATASET_PROTECTION_REFUSED " + datasetId, "2:commit"),
                ledger.operations.stream().filter(o -> o.startsWith("2:")).toList());
        assertEquals(DatasetStatus.FAILED, ledger.dataset.status());
        assertEquals(before, storedFiles());
        assertEquals(422, Reason.MARKING_REFUSED.status());
        assertEquals(5, DatasetProtectionService.DETERMINISTIC.size());
    }

    @Test
    void aSourceChangedBetweenTheTwoPassesIsAnIntegrityFailureNeverFailed() throws Exception {
        var opened = new AtomicInteger();
        byte[] altered = originalCsv.clone();
        altered[altered.length - 3] = (byte) (altered[altered.length - 3] == '5' ? '6' : '5');
        var changing = new ProtectionStorage(store, marking, (ref, object, keyVersion) ->
                new ByteArrayInputStream(opened.incrementAndGet() == 1 ? originalCsv : altered));
        var before = storedFiles();

        assertEquals(Reason.INTEGRITY, refusal(service(new ImportLimiter(4), changing), org, "{}"));
        assertEquals(2, opened.get(), "deux passes");
        assertEquals(List.of("1:read dataset", "1:read version", "1:read schema", "1:read seal key", "1:commit"),
                ledger.operations,
                "ni statut, ni audit : un 503 n'est pas une décision sur la requête");
        assertEquals(DatasetStatus.IMPORTED, ledger.dataset.status());
        assertEquals(before, storedFiles(), "copie partielle supprimée");
        assertEquals(503, Reason.INTEGRITY.status());
    }

    @Test
    void aSourceThatDoesNotMatchTheRecordedDigestIsRefused() throws Exception {
        byte[] wrong = sha256("autre contenu".getBytes(StandardCharsets.UTF_8));
        ledger = new MemoryLedger();
        transactions = new Transactions(ledger);
        storeOriginal(ImportFixtures.SENSOR_CONFIG, originalCsv, wrong);
        var before = storedFiles();
        assertEquals(Reason.INTEGRITY, refusal(service(), org, "{}"));
        assertNull(ledger.insertedVersion);
        assertEquals(DatasetStatus.IMPORTED, ledger.dataset.status());
        assertEquals(before, storedFiles());
    }

    @Test
    void anAlteredStoredFileIsRefused() throws Exception {
        var file = dataDir.resolve(ledger.original.content().storageRef());
        byte[] bytes = Files.readAllBytes(file);
        bytes[bytes.length / 2] ^= 1;
        Files.write(file, bytes);
        assertEquals(Reason.INTEGRITY, refusal(service(), org, "{}"));
        assertEquals(DatasetStatus.IMPORTED, ledger.dataset.status());
    }

    @Test
    void missingKeysOrConfigurationGive503OnlyOnceTheDatasetIsFound() throws Exception {
        Files.delete(keyDir.resolve(MarkingKeys.FILE_NAME));
        var before = storedFiles();
        assertEquals(Reason.UNAVAILABLE, refusal(service(), org, "{}"));
        assertEquals(before, storedFiles());

        var unconfigured = new DatasetProtectionService(ledger, new ImportLimiter(4), () -> {
            throw new DatasetImportException(DatasetImportException.Reason.UNAVAILABLE, "variable absente");
        });
        assertEquals(Reason.UNAVAILABLE, refusal(unconfigured, org, "{}"));
        assertFalse(ledger.operations.stream().anyMatch(o -> o.contains("audit")), "5xx non audité");
    }

    @Test
    void invalidParametersAreRefusedAndAuditedWithoutReadingTheDataset() {
        assertEquals(Reason.PARAMETERS_OUT_OF_RANGE, refusal(service(), org, "{\"gamma\": 21}"));
        assertEquals(Reason.INVALID_PARAMETERS, refusal(service(), org, "{\"keyVersion\": 1}"));
        assertEquals(Reason.TOO_LARGE, refusal(service(), org, " ".repeat(2000)));
        assertEquals(List.of("1:audit DATASET_PROTECTION_REFUSED null", "1:commit",
                        "2:audit DATASET_PROTECTION_REFUSED null", "2:commit",
                        "3:audit DATASET_PROTECTION_REFUSED null", "3:commit"), ledger.operations);
        var notJson = assertThrows(DatasetProtectionException.class, () -> service().protect(transactions, who(org),
                correlation, datasetId, "text/plain", new ByteArrayInputStream("gamma=5".getBytes())));
        assertEquals(Reason.NOT_JSON, notJson.reason());
    }

    @Test
    void theLimiterIsSharedWithImports() {
        var limiter = new ImportLimiter(1);
        try (var running = limiter.acquire(org)) {
            assertEquals(Reason.BUSY, refusal(service(limiter, ProtectionStorage.of(store, marking)), org, "{}"));
            assertTrue(ledger.operations.contains("1:audit DATASET_PROTECTION_REFUSED null"), "429 audité");
        }
        ledger.operations.clear();
        try (var otherOrganization = limiter.acquire(UUID.randomUUID())) {
            assertEquals(Reason.CAPACITY, refusal(service(limiter, ProtectionStorage.of(store, marking)), org, "{}"));
            assertEquals(List.of(), ledger.operations, "503 non audité");
        }
        assertEquals(429, Reason.BUSY.status());
        assertEquals(503, Reason.CAPACITY.status());
    }

    @Test
    void anUnauditableRefusalBecomes503() {
        ledger.dataset = null;
        transactions.failing = true;
        assertEquals(Reason.UNAVAILABLE, refusal(service(), org, "{}"));
    }

    @Test
    void theMarkingKeyNeverAppearsInLogsRecordsOrResults() throws Exception {
        var result = protect(service(), "{}");
        ledger.dataset = null;
        refusal(service(), org, "{}");

        var secret = ImportFixtures.markingSecret(keyDir, 2);
        byte[] derived = MarkingKeys.deriveBytes(secret, MarkingKeys.info(org, datasetId, ledger.original.content().id()));
        var everything = logText() + ledger.insertedProtection + ledger.insertedVersion + JsonText.write(result.quality())
                + ledger.insertedProtection.qualityReport() + ledger.operations;
        for (byte[] key : new byte[][] {secret.getEncoded(), derived}) {
            for (var form : new String[] {HexFormat.of().formatHex(key), HexFormat.of().withUpperCase().formatHex(key),
                    Base64.getEncoder().encodeToString(key), Base64.getUrlEncoder().withoutPadding().encodeToString(key)}) {
                assertFalse(everything.contains(form), "clé trouvée");
            }
        }
        assertTrue(logText().contains("NOT_FOUND"), "le refus est bien journalisé : " + logText());
    }
}
