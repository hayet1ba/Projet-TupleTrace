package tn.supcom.tupletrace.api.dataset;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.junit.jupiter.api.io.TempDir;
import tn.supcom.tupletrace.api.dataset.DatasetProtectionException.Reason;
import tn.supcom.tupletrace.domain.dataset.DatasetStatus;
import tn.supcom.tupletrace.domain.dataset.VersionKind;
import tn.supcom.tupletrace.domain.dataset.jdbc.DatasetProtectionRepository;
import tn.supcom.tupletrace.domain.dataset.jdbc.DatasetRepository;
import tn.supcom.tupletrace.domain.dataset.jdbc.DatasetVersionRepository;
import tn.supcom.tupletrace.security.AccessTokens;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.text.MessageFormat;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.logging.Handler;
import java.util.logging.LogRecord;
import java.util.logging.Logger;

import static org.junit.jupiter.api.Assertions.*;
import static tn.supcom.tupletrace.api.dataset.ImportFixtures.*;

/**
 * Protection complète sur la base PostgreSQL 17 jetable du profil postgres-it : services réels
 * (import puis protection), dépôts réels, AuditTrail réel, triggers V10/V12, compte tt_app, stockage
 * chiffré et clés de marquage dans des répertoires temporaires. Seule la UserTransaction de WildFly
 * est remplacée par une transaction JDBC équivalente.
 *
 * <p>Le schéma doit déjà être migré (module db, qui passe avant ce module dans le profil postgres-it).
 * Non couvert ici (il faudrait WildFly) : rôle et scope insuffisants, refusés avant la ressource ;
 * voir OAuthHttpsChecks, DatasetAccessRulesTest et DatasetResourceTest.
 */
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class DatasetProtectionIT {
    private static final int ROWS = 600;
    private static final String JSON = "application/json";

    private final String url = required("TT_JDBC_URL");
    private final String migrationPassword = required("TT_MIGRATION_PASSWORD");
    private final String appPassword = required("TT_APP_PASSWORD");
    private final DatasetRepository datasets = new DatasetRepository();
    private final DatasetVersionRepository versions = new DatasetVersionRepository();
    private final DatasetProtectionRepository protections = new DatasetProtectionRepository();

    // Statiques : remplis avant @BeforeAll (voir DatasetImportIT).
    @TempDir static Path keyDir;
    @TempDir static Path dataDir;

    private SegmentedAeadStore store;
    private DatasetImportService imports;
    private ProtectionStorage storage;
    private UUID orgA;
    private UUID orgB;
    private UUID ownerA;
    private UUID ownerB;

    private static String required(String name) {
        var value = System.getenv(name);
        if (value == null || value.isBlank()) {
            throw new IllegalStateException("Variable requise : " + name);
        }
        return value;
    }

    private Connection migrator() throws SQLException {
        return DriverManager.getConnection(url, "tt_migrator", migrationPassword);
    }

    private Connection application() throws SQLException {
        return DriverManager.getConnection(url, "tt_app", appPassword);
    }

    /** Équivalent JDBC de JtaBusinessTransactions ; panne injectable juste avant le commit de la n-ième transaction. */
    private final class JdbcTransactions implements BusinessTransactions {
        private final int failingRun;
        private int runs;

        JdbcTransactions() {
            this(0);
        }

        JdbcTransactions(int failingRun) {
            this.failingRun = failingRun;
        }

        @Override
        public <T> T run(Work<T> work) throws Exception {
            runs++;
            try (var connection = application()) {
                connection.setAutoCommit(false);
                try {
                    T result = work.run(connection);
                    if (runs == failingRun) {
                        throw new SQLException("panne simulée avant le commit", "08006");
                    }
                    connection.commit();
                    return result;
                } finally {
                    if (!connection.getAutoCommit()) {
                        connection.rollback(); // sans effet après un commit réussi
                    }
                }
            }
        }
    }

    private static AccessTokens.Identity identity(UUID organization, UUID subject, String scope) {
        return new AccessTokens.Identity(subject, UUID.randomUUID(), Instant.now().plusSeconds(300),
                organization, null, scope);
    }

    private static String scalar(Connection connection, String sql, Object... values) throws SQLException {
        try (var query = connection.prepareStatement(sql)) {
            for (int i = 0; i < values.length; i++) {
                query.setObject(i + 1, values[i]);
            }
            try (var rows = query.executeQuery()) {
                assertTrue(rows.next(), sql);
                return rows.getString(1);
            }
        }
    }

    private String asMigrator(String sql, Object... values) throws SQLException {
        try (var db = migrator()) {
            return scalar(db, sql, values);
        }
    }

    /** Événements d'audit d'une requête : « TYPE organisation acteur cible ». */
    private List<String> auditOf(UUID correlation) throws SQLException {
        try (var db = migrator(); var query = db.prepareStatement("""
                SELECT event_type, organization_id, actor_id, target_id FROM tt.audit_event
                WHERE correlation_id = ? ORDER BY sequence_no""")) {
            query.setObject(1, correlation);
            try (var rows = query.executeQuery()) {
                var events = new ArrayList<String>();
                while (rows.next()) {
                    events.add(rows.getString(1) + " " + rows.getString(2) + " " + rows.getString(3) + " "
                            + rows.getString(4));
                }
                return events;
            }
        }
    }

    private UUID importAs(UUID organization, UUID owner, String config, String filename) {
        return imports.importDataset(new JdbcTransactions(), identity(organization, owner, "datasets:import"),
                UUID.randomUUID(), CONTENT_TYPE, multipart(config, filename, new GeneratedCsv(ROWS)))
                .dataset().id();
    }

    private DatasetProtectionService protection(ImportLimiter limiter) {
        return new DatasetProtectionService(new ProtectionLedger.Jdbc(), limiter, () -> storage);
    }

    private DatasetProtectionService.ProtectionResult protect(DatasetProtectionService service, BusinessTransactions tx,
                                                              UUID organization, UUID owner, UUID correlation,
                                                              UUID dataset, String body) {
        return service.protect(tx, identity(organization, owner, "datasets:protect"), correlation, dataset, JSON,
                new ByteArrayInputStream(body.getBytes(StandardCharsets.UTF_8)));
    }

    private Reason refused(Callable<?> call) {
        return assertThrows(DatasetProtectionException.class, call::call).reason();
    }

    private Set<Path> storedFiles() throws Exception {
        return Set.copyOf(filesIn(dataDir));
    }

    private String status(UUID dataset) throws SQLException {
        return asMigrator("SELECT status FROM tt.dataset WHERE id = ?", dataset);
    }

    private long protectionsOf(UUID dataset) throws SQLException {
        return Long.parseLong(asMigrator("SELECT count(*) FROM tt.dataset_protection WHERE dataset_id = ?", dataset));
    }

    @BeforeAll
    void createTwoOrganizationsAndKeys() throws Exception {
        try (var db = migrator()) {
            assertEquals("tt.dataset_protection",
                    scalar(db, "SELECT coalesce(to_regclass('tt.dataset_protection')::text, '')"),
                    "Schéma non migré (V12) : lancer le profil postgres-it depuis la racine");
            db.setAutoCommit(false);
            orgA = UUID.fromString(scalar(db, "INSERT INTO tt.organization(name) VALUES ('Protection A') RETURNING id"));
            orgB = UUID.fromString(scalar(db, "INSERT INTO tt.organization(name) VALUES ('Protection B') RETURNING id"));
            String user = "INSERT INTO tt.app_user(organization_id,email) VALUES (?,?) RETURNING id";
            ownerA = UUID.fromString(scalar(db, user, orgA, "protect-a-" + UUID.randomUUID() + "@example.invalid"));
            ownerB = UUID.fromString(scalar(db, user, orgB, "protect-b-" + UUID.randomUUID() + "@example.invalid"));
            db.commit();
        }
        store = new SegmentedAeadStore(dataDir, ImportFixtures.keys(keyDir, 1));
        imports = new DatasetImportService(store, new ImportLimiter(4));
        storage = ProtectionStorage.of(store, ImportFixtures.markingKeys(keyDir, 1, 2));
    }

    @Test
    void aProtectionIsRecordedCoherentlyAndAuditedWithTheRequestCorrelation() throws Exception {
        UUID id = importAs(orgA, ownerA, SENSOR_CONFIG, "capteurs.csv");
        UUID correlation = UUID.randomUUID();
        var result = protect(protection(new ImportLimiter(4)), new JdbcTransactions(), orgA, ownerA, correlation, id,
                "{\"gamma\": 6}");
        assertEquals(DatasetStatus.PROTECTED, result.summary().dataset().status());
        assertEquals(2, result.summary().latestVersion());

        assertEquals(List.of("DATASET_PROTECTED " + orgA + " " + ownerA + " " + id), auditOf(correlation));
        assertEquals("PROTECTED", status(id));
        try (var db = application()) {
            var protected_ = versions.latest(db, orgA, id).orElseThrow().content();
            var original = versions.find(db, orgA, protected_.parentVersionId()).orElseThrow().content();
            assertEquals(VersionKind.PROTECTED, protected_.kind());
            assertEquals(VersionKind.ORIGINAL, original.kind());
            assertEquals(original.rowCount(), protected_.rowCount());
            assertEquals(ROWS, protected_.rowCount());
            assertEquals(original.schemaVersion(), protected_.schemaVersion());

            var row = protections.latest(db, orgA, id).orElseThrow().content();
            assertEquals(original.id(), row.sourceVersionId());
            assertEquals(protected_.id(), row.protectedVersionId());
            assertEquals(1, row.schemeVersion());
            assertEquals(2, row.markingKeyVersion());
            assertEquals(6, row.gamma());
            assertEquals(original.contentSha256(), row.sourceSha256());
            assertEquals(ownerA, row.createdBy());
            assertTrue(protections.latest(db, orgB, id).isEmpty(), "filtré par organisation");

            // La copie protégée se relit, a l'empreinte enregistrée et diffère de l'original.
            byte[] copy;
            try (var in = store.open(protected_.storageRef(),
                    new SegmentedAeadStore.ObjectId(orgA, id, protected_.id()), protected_.keyVersion())) {
                copy = in.readAllBytes();
            }
            byte[] plain;
            try (var in = store.open(original.storageRef(),
                    new SegmentedAeadStore.ObjectId(orgA, id, original.id()), original.keyVersion())) {
                plain = in.readAllBytes();
            }
            assertArrayEquals(protected_.contentSha256().bytes(), MessageDigest.getInstance("SHA-256").digest(copy));
            assertFalse(java.util.Arrays.equals(plain, copy));
        }
        // Rapport sans extrêmes, à toute profondeur (vérifié par PostgreSQL lui-même). Pas d'opérateur
        // @? ici : le pilote JDBC prendrait son « ? » pour un paramètre ; jsonb_path_exists est équivalent.
        for (var key : QualityReportJson.FORBIDDEN_KEYS) {
            assertEquals("f", asMigrator("SELECT bool_or(jsonb_path_exists(quality_report, ('lax $.**.' || ?)::jsonpath))"
                    + " FROM tt.dataset_protection WHERE dataset_id = ?", key, id), key);
        }
        assertEquals("1", asMigrator("SELECT count(*) FROM tt.dataset_protection WHERE dataset_id = ?", id));
        assertEquals(String.valueOf(ROWS), asMigrator(
                "SELECT quality_report->>'tuples' FROM tt.dataset_protection WHERE dataset_id = ?", id));
        assertTrue(filesIn(dataDir).stream().noneMatch(p -> p.getFileName().toString().endsWith(".tmp")));
    }

    @Test
    void readRoutesShowOnlyPublicFieldsAndOnlyToTheOrganization() throws Exception {
        UUID id = importAs(orgA, ownerA, SENSOR_CONFIG, "lecture.csv");
        var queries = new DatasetQueries();
        String before = JsonText.write(queries.item(new JdbcTransactions(), orgA, id).orElseThrow());
        assertTrue(before.contains("\"status\":\"IMPORTED\"") && before.endsWith("\"protection\":null}"), before);

        protect(protection(new ImportLimiter(4)), new JdbcTransactions(), orgA, ownerA, UUID.randomUUID(), id, "{}");
        String item = JsonText.write(queries.item(new JdbcTransactions(), orgA, id).orElseThrow());
        assertTrue(item.contains("\"status\":\"PROTECTED\"") && item.contains("\"protection\":{\"gamma\":5,\"quality\":{"),
                item);
        String list = JsonText.write(queries.list(new JdbcTransactions(), orgA));
        assertTrue(list.contains(id.toString()));

        try (var db = application()) {
            var version = versions.latest(db, orgA, id).orElseThrow().content();
            for (var internal : new String[] {version.storageRef(), version.contentSha256().hex(), ".ttseg",
                    orgA.toString(), ownerA.toString(), "markingKeyVersion", "keyVersion", "sourceSha256",
                    "minBefore", "maxBefore", "minAfter", "maxAfter"}) {
                assertFalse(item.contains(internal), internal);
                assertFalse(list.contains(internal), internal);
            }
        }
        // Une autre organisation : rien, ni dans le détail ni dans la liste.
        assertTrue(queries.item(new JdbcTransactions(), orgB, id).isEmpty());
        assertFalse(JsonText.write(queries.list(new JdbcTransactions(), orgB)).contains(id.toString()));
    }

    @Test
    void anotherOrganizationGets404AuditedWithoutTarget() throws Exception {
        UUID id = importAs(orgA, ownerA, SENSOR_CONFIG, "prive.csv");
        var before = storedFiles();
        UUID correlation = UUID.randomUUID();
        assertEquals(Reason.NOT_FOUND, refused(() -> protect(protection(new ImportLimiter(4)), new JdbcTransactions(),
                orgB, ownerB, correlation, id, "{}")));
        assertEquals(List.of("DATASET_PROTECTION_REFUSED " + orgB + " " + ownerB + " null"), auditOf(correlation));
        assertEquals("IMPORTED", status(id));
        assertEquals(before, storedFiles());
        // Même réponse pour un identifiant qui n'existe nulle part.
        assertEquals(Reason.NOT_FOUND, refused(() -> protect(protection(new ImportLimiter(4)), new JdbcTransactions(),
                orgA, ownerA, UUID.randomUUID(), UUID.randomUUID(), "{}")));
    }

    @Test
    void aSecondProtectionIs409() throws Exception {
        UUID id = importAs(orgA, ownerA, SENSOR_CONFIG, "deux-fois.csv");
        var service = protection(new ImportLimiter(4));
        protect(service, new JdbcTransactions(), orgA, ownerA, UUID.randomUUID(), id, "{}");
        var before = storedFiles();
        UUID correlation = UUID.randomUUID();
        assertEquals(Reason.ALREADY_PROTECTED, refused(() -> protect(service, new JdbcTransactions(), orgA, ownerA,
                correlation, id, "{\"gamma\": 9}")));
        assertEquals(List.of("DATASET_PROTECTION_REFUSED " + orgA + " " + ownerA + " " + id), auditOf(correlation));
        assertEquals(1, protectionsOf(id));
        assertEquals("PROTECTED", status(id));
        assertEquals(before, storedFiles());
    }

    @Test
    void twoConcurrentProtectionsGiveExactlyOneSuccess() throws Exception {
        UUID id = importAs(orgA, ownerA, SENSOR_CONFIG, "concurrence.csv");
        var before = storedFiles();
        var start = new CountDownLatch(1);
        // Deux limiteurs : comme deux instances WildFly, seul le verrou PostgreSQL départage.
        var services = List.of(protection(new ImportLimiter(4)), protection(new ImportLimiter(4)));
        var pool = Executors.newFixedThreadPool(2);
        try {
            var outcomes = new ArrayList<Future<String>>();
            for (var service : services) {
                outcomes.add(pool.submit(() -> {
                    start.await();
                    try {
                        protect(service, new JdbcTransactions(), orgA, ownerA, UUID.randomUUID(), id, "{}");
                        return "OK";
                    } catch (DatasetProtectionException refused) {
                        return refused.reason().name();
                    }
                }));
            }
            start.countDown();
            var results = new ArrayList<String>();
            for (var outcome : outcomes) {
                results.add(outcome.get());
            }
            results.sort(null);
            assertEquals(List.of("ALREADY_PROTECTED", "OK"), results);
        } finally {
            pool.shutdownNow();
        }
        assertEquals(1, protectionsOf(id));
        assertEquals("2", asMigrator("SELECT count(*) FROM tt.dataset_version WHERE dataset_id = ?", id));
        assertEquals(before.size() + 1, storedFiles().size(), "le fichier du perdant est supprimé");
    }

    @Test
    void aDeterministicRefusalMarksTheDatasetFailedWithItsAudit() throws Exception {
        String noEligible = SENSOR_CONFIG.replace(
                "\"role\": \"ELIGIBLE\", \"tolerance\": 0.05, \"step\": 0.01", "\"role\": \"INTERDIT\"");
        UUID id = importAs(orgA, ownerA, noEligible, "sans-colonne-eligible.csv");
        var before = storedFiles();
        UUID correlation = UUID.randomUUID();
        assertEquals(Reason.MARKING_REFUSED, refused(() -> protect(protection(new ImportLimiter(4)),
                new JdbcTransactions(), orgA, ownerA, correlation, id, "{}")));
        assertEquals("FAILED", status(id));
        assertEquals(List.of("DATASET_PROTECTION_REFUSED " + orgA + " " + ownerA + " " + id), auditOf(correlation));
        assertEquals(0, protectionsOf(id));
        assertEquals(before, storedFiles());
        // FAILED est définitif : une nouvelle tentative obtient 409, le statut ne bouge plus.
        assertEquals(Reason.ALREADY_PROTECTED, refused(() -> protect(protection(new ImportLimiter(4)),
                new JdbcTransactions(), orgA, ownerA, UUID.randomUUID(), id, "{}")));
        assertEquals("FAILED", status(id));
    }

    @Test
    void aFailureBeforeCommitLeavesNeitherRowsNorFileNorStatusChange() throws Exception {
        UUID id = importAs(orgA, ownerA, SENSOR_CONFIG, "panne.csv");
        var before = storedFiles();
        UUID correlation = UUID.randomUUID();
        // Transaction 1 : lecture ; transaction 2 : enregistrement, en panne juste avant le commit.
        assertEquals(Reason.UNAVAILABLE, refused(() -> protect(protection(new ImportLimiter(4)),
                new JdbcTransactions(2), orgA, ownerA, correlation, id, "{}")));
        assertEquals("IMPORTED", status(id), "ni PROTECTED ni FAILED");
        assertEquals(0, protectionsOf(id));
        assertEquals("1", asMigrator("SELECT count(*) FROM tt.dataset_version WHERE dataset_id = ?", id));
        assertEquals(List.of(), auditOf(correlation), "DATASET_PROTECTED annulé avec le reste ; un 503 n'est pas audité");
        assertEquals(before, storedFiles(), "copie publiée puis supprimée");
        // Le jeu reste protégeable.
        protect(protection(new ImportLimiter(4)), new JdbcTransactions(), orgA, ownerA, UUID.randomUUID(), id, "{}");
        assertEquals("PROTECTED", status(id));
    }

    @Test
    void theMarkingKeyIsNeverInTheDatabaseNorInTheLogs() throws Exception {
        var logs = new ArrayList<LogRecord>();
        Handler capture = new Handler() {
            @Override
            public synchronized void publish(LogRecord record) {
                logs.add(record);
            }

            @Override
            public void flush() {}

            @Override
            public void close() {}
        };
        Logger.getLogger("").addHandler(capture);
        UUID id;
        try {
            id = importAs(orgA, ownerA, SENSOR_CONFIG, "secret.csv");
            protect(protection(new ImportLimiter(4)), new JdbcTransactions(), orgA, ownerA, UUID.randomUUID(), id, "{}");
            refused(() -> protect(protection(new ImportLimiter(4)), new JdbcTransactions(), orgA, ownerA,
                    UUID.randomUUID(), id, "{}"));
        } finally {
            Logger.getLogger("").removeHandler(capture);
        }
        UUID source;
        try (var db = application()) {
            source = protections.latest(db, orgA, id).orElseThrow().content().sourceVersionId();
        }
        var secret = ImportFixtures.markingSecret(keyDir, 2);
        byte[] derived = MarkingKeys.deriveBytes(secret, MarkingKeys.info(orgA, id, source));
        var forms = new ArrayList<String>();
        for (byte[] key : new byte[][] {secret.getEncoded(), derived}) {
            forms.add(HexFormat.of().formatHex(key));
            forms.add(HexFormat.of().withUpperCase().formatHex(key));
            forms.add(Base64.getEncoder().encodeToString(key));
        }

        // Toutes les lignes de toutes les tables du schéma tt, en JSON (bytea en hexadécimal).
        var dump = new StringBuilder();
        try (var db = migrator(); var tables = db.createStatement()
                .executeQuery("SELECT tablename FROM pg_tables WHERE schemaname = 'tt' ORDER BY tablename")) {
            var names = new ArrayList<String>();
            while (tables.next()) {
                names.add(tables.getString(1));
            }
            for (var table : names) {
                try (var rows = db.createStatement().executeQuery(
                        "SELECT to_jsonb(t)::text FROM tt." + table + " t")) { // noms issus du catalogue
                    while (rows.next()) {
                        dump.append(rows.getString(1)).append('\n');
                    }
                }
            }
        }
        var logText = new StringBuilder();
        for (var record : logs) {
            logText.append(record.getParameters() == null ? record.getMessage()
                    : MessageFormat.format(record.getMessage(), record.getParameters())).append('\n');
        }
        assertTrue(dump.length() > 0 && logText.toString().contains("ALREADY_PROTECTED"));
        for (var form : forms) {
            assertFalse(dump.toString().contains(form), "clé trouvée en base");
            assertFalse(logText.toString().contains(form), "clé trouvée dans le journal");
        }
    }
}
