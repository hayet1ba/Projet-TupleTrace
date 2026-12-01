package tn.supcom.tupletrace.api.dataset;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.junit.jupiter.api.io.TempDir;
import tn.supcom.tupletrace.api.dataset.DatasetImportException.Reason;
import tn.supcom.tupletrace.api.dataset.ImportFixtures.FormPart;
import tn.supcom.tupletrace.api.dataset.ImportFixtures.GeneratedCsv;
import tn.supcom.tupletrace.domain.dataset.DatasetStatus;
import tn.supcom.tupletrace.domain.dataset.DatasetSummary;
import tn.supcom.tupletrace.domain.dataset.Sha256Digest;
import tn.supcom.tupletrace.domain.dataset.jdbc.DatasetRepository;
import tn.supcom.tupletrace.domain.dataset.jdbc.DatasetVersionRepository;
import tn.supcom.tupletrace.security.AccessTokens;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;
import static tn.supcom.tupletrace.api.dataset.ImportFixtures.*;

/**
 * Import complet sur la base PostgreSQL 17 jetable du profil postgres-it : service réel, dépôts
 * réels, AuditTrail réel, compte tt_app. Seule la UserTransaction de WildFly est remplacée par une
 * transaction JDBC équivalente (une connexion, commit ou rollback).
 *
 * <p>Le schéma doit déjà être migré : dans le profil postgres-it, ce module dépend du module db,
 * qui passe donc avant lui et applique toutes les migrations, V1 à V11 aujourd'hui (PostgresIT exige un schéma vide au départ).
 * Les organisations et comptes de test sont créés par tt_migrator ; l'audit est relu par lui.
 *
 * <p>Non couvert ici (il faudrait WildFly) : rôle insuffisant et scope insuffisant, refusés avant
 * la ressource par web.xml et AccountAuthentication ; voir DatasetAccessRulesTest et DatasetResourceTest.
 */
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class DatasetImportIT {
    private final String url = required("TT_JDBC_URL");
    private final String migrationPassword = required("TT_MIGRATION_PASSWORD");
    private final String appPassword = required("TT_APP_PASSWORD");
    private final DatasetRepository datasets = new DatasetRepository();
    private final DatasetVersionRepository versions = new DatasetVersionRepository();

    // Statiques : JUnit ne remplit les champs @TempDir d'instance qu'avant chaque test (beforeEach),
    // donc après @BeforeAll. Un champ statique est rempli avant @BeforeAll, une fois pour la classe.
    @TempDir static Path keyDir;
    @TempDir static Path dataDir;

    private SegmentedAeadStore store;
    private DatasetImportService service;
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

    /** Équivalent JDBC de JtaBusinessTransactions, avec une panne injectable juste avant le commit. */
    private final class JdbcTransactions implements BusinessTransactions {
        private final boolean failBeforeCommit;

        JdbcTransactions(boolean failBeforeCommit) {
            this.failBeforeCommit = failBeforeCommit;
        }

        @Override
        public <T> T run(Work<T> work) throws Exception {
            try (var connection = application()) {
                connection.setAutoCommit(false);
                try {
                    T result = work.run(connection);
                    if (failBeforeCommit) {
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

    private static AccessTokens.Identity identity(UUID organization, UUID subject) {
        return new AccessTokens.Identity(subject, UUID.randomUUID(), Instant.now().plusSeconds(300),
                organization, null, "datasets:import");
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

    private long datasetsNamed(UUID organization, String name) throws SQLException {
        try (var db = migrator()) {
            return Long.parseLong(scalar(db, "SELECT count(*) FROM tt.dataset WHERE organization_id = ? AND name = ?",
                    organization, name));
        }
    }

    private Set<Path> storedFiles() throws Exception {
        return Set.copyOf(filesIn(dataDir));
    }

    private DatasetSummary importAs(UUID organization, UUID owner, UUID correlation, String filename, String csv) {
        return service.importDataset(new JdbcTransactions(false), identity(organization, owner), correlation,
                CONTENT_TYPE, new ByteArrayInputStream(multipart(FormPart.config(SENSOR_CONFIG),
                        FormPart.file(filename, csv))));
    }

    @BeforeAll
    void createTwoOrganizationsAndKeys() throws Exception {
        try (var db = migrator()) {
            assertEquals("tt.dataset_version", scalar(db, "SELECT coalesce(to_regclass('tt.dataset_version')::text, '')"),
                    "Schéma non migré : lancer le profil postgres-it depuis la racine (le module db passe avant)");
            db.setAutoCommit(false);
            orgA = UUID.fromString(scalar(db, "INSERT INTO tt.organization(name) VALUES ('Import A') RETURNING id"));
            orgB = UUID.fromString(scalar(db, "INSERT INTO tt.organization(name) VALUES ('Import B') RETURNING id"));
            String user = "INSERT INTO tt.app_user(organization_id,email) VALUES (?,?) RETURNING id";
            ownerA = UUID.fromString(scalar(db, user, orgA, "import-a-" + UUID.randomUUID() + "@example.invalid"));
            ownerB = UUID.fromString(scalar(db, user, orgB, "import-b-" + UUID.randomUUID() + "@example.invalid"));
            db.commit();
        }
        store = new SegmentedAeadStore(dataDir, ImportFixtures.keys(keyDir, 1));
        service = new DatasetImportService(store, new ImportLimiter(4));
    }

    @Test
    void nominalImportIsEncryptedStoredAndAuditedWithTheRequestCorrelation() throws Exception {
        UUID correlation = UUID.randomUUID();
        var summary = importAs(orgA, ownerA, correlation, "mesures_capteurs.csv", SENSOR_CSV);
        UUID id = summary.dataset().id();
        assertEquals(DatasetStatus.IMPORTED, summary.dataset().status());
        assertEquals("mesures_capteurs.csv", summary.dataset().name());
        assertEquals(orgA, summary.dataset().organizationId(), "organisation issue de l'identité");
        assertEquals(ownerA, summary.dataset().createdBy());
        assertEquals(1, summary.latestVersion());
        assertEquals(3, summary.rowCount());

        // Audit : un seul événement, dans la même transaction, avec la corrélation de la requête.
        assertEquals(List.of("DATASET_IMPORTED " + orgA + " " + ownerA + " " + id), auditOf(correlation));

        // Métadonnées relues par tt_app, filtrées par organisation.
        try (var db = application()) {
            assertEquals(summary, datasets.findSummary(db, orgA, id).orElseThrow());
            assertEquals(ImportConfigParser.parse(SENSOR_CONFIG.getBytes(StandardCharsets.UTF_8)).definition(),
                    datasets.findSchema(db, orgA, id, 1).orElseThrow());
            var version = versions.latest(db, orgA, id).orElseThrow().content();
            assertEquals(1, version.keyVersion());
            assertEquals(SegmentedAeadStore.FORMAT_VERSION, version.formatVersion());
            assertEquals(3, version.rowCount());

            // Le fichier est chiffré : aucune valeur du CSV n'y apparaît en clair.
            Path file = dataDir.resolve(version.storageRef());
            String raw = new String(Files.readAllBytes(file), StandardCharsets.ISO_8859_1);
            assertFalse(raw.contains("S1") || raw.contains("21.5") || raw.contains("record_id"));

            // Relu et déchiffré, il redonne la forme canonique, dont le SHA-256 est en base.
            byte[] canonical;
            try (InputStream in = store.open(version.storageRef(),
                    new SegmentedAeadStore.ObjectId(orgA, id, version.id()), version.keyVersion())) {
                canonical = in.readAllBytes();
            }
            assertEquals(version.contentSha256(), Sha256Digest.of(MessageDigest.getInstance("SHA-256").digest(canonical)));
            String text = new String(canonical, StandardCharsets.UTF_8);
            assertTrue(text.startsWith("record_id,sensor_id,temperature\n1,S1,21.5"), text);
            assertEquals(4, text.lines().count());
        }
        assertTrue(filesIn(dataDir).stream().noneMatch(p -> p.getFileName().toString().endsWith(".tmp")));
    }

    @Test
    void anotherOrganizationSeesNothing() throws Exception {
        var summary = importAs(orgA, ownerA, UUID.randomUUID(), "confidentiel.csv", SENSOR_CSV);
        UUID id = summary.dataset().id();
        try (var db = application()) {
            assertTrue(datasets.find(db, orgB, id).isEmpty());
            assertTrue(datasets.findSummary(db, orgB, id).isEmpty());
            assertTrue(datasets.findSchema(db, orgB, id, 1).isEmpty());
            assertTrue(versions.latest(db, orgB, id).isEmpty());
            assertTrue(datasets.listSummaries(db, orgB, DatasetRepository.MAX_LIST).stream()
                    .noneMatch(s -> s.dataset().id().equals(id)));
        }
        // Et B importe le même fichier pour son compte, sans conflit avec A.
        var mine = importAs(orgB, ownerB, UUID.randomUUID(), "confidentiel.csv", SENSOR_CSV);
        assertEquals(orgB, mine.dataset().organizationId());
        assertNotEquals(id, mine.dataset().id());
    }

    @Test
    void duplicatePrimaryKeyRejectsEverythingAndIsAudited() throws Exception {
        var before = storedFiles();
        UUID correlation = UUID.randomUUID();
        var refusal = assertThrows(DatasetImportException.class,
                () -> importAs(orgA, ownerA, correlation, "doublon.csv", SENSOR_CSV + "3,S3,18.00\n"));
        assertEquals(Reason.CSV_REJECTED, refusal.reason());
        assertEquals(0, datasetsNamed(orgA, "doublon.csv"));
        assertEquals(List.of("DATASET_IMPORT_REJECTED " + orgA + " " + ownerA + " null"), auditOf(correlation));
        assertEquals(before, storedFiles(), "fichier temporaire supprimé");
    }

    @Test
    void aTooLargeFileIsRejectedAndAudited() throws Exception {
        var before = storedFiles();
        UUID correlation = UUID.randomUUID();
        var refusal = assertThrows(DatasetImportException.class, () -> service.importDataset(new JdbcTransactions(false),
                identity(orgA, ownerA), correlation, CONTENT_TYPE,
                multipart(SENSOR_WITH_NOTE_CONFIG, "enorme.csv", new GeneratedCsv(2_000_000, 100))));
        assertEquals(Reason.TOO_LARGE, refusal.reason());
        assertEquals(413, refusal.reason().status());
        assertEquals(0, datasetsNamed(orgA, "enorme.csv"));
        assertEquals(List.of("DATASET_IMPORT_REJECTED " + orgA + " " + ownerA + " null"), auditOf(correlation));
        assertEquals(before, storedFiles());
    }

    @Test
    void aFailureBeforeCommitLeavesNeitherRowsNorFile() throws Exception {
        var before = storedFiles();
        UUID correlation = UUID.randomUUID();
        var refusal = assertThrows(DatasetImportException.class, () -> service.importDataset(new JdbcTransactions(true),
                identity(orgA, ownerA), correlation, CONTENT_TYPE, new ByteArrayInputStream(multipart(
                        FormPart.config(SENSOR_CONFIG), FormPart.file("annule.csv", SENSOR_CSV)))));
        assertEquals(Reason.UNAVAILABLE, refusal.reason());
        assertEquals(0, datasetsNamed(orgA, "annule.csv"));
        assertEquals(List.of(), auditOf(correlation), "l'événement DATASET_IMPORTED a été annulé avec le reste");
        assertEquals(before, storedFiles(), "fichier publié puis supprimé");
    }

    @Test
    void theDatabaseRefusesAnAuthorFromAnotherOrganization() throws Exception {
        // Identité incohérente (ne peut pas venir d'AccountAuthentication) : le trigger V10 la refuse,
        // toute la transaction est annulée.
        var before = storedFiles();
        UUID correlation = UUID.randomUUID();
        var refusal = assertThrows(DatasetImportException.class,
                () -> importAs(orgA, ownerB, correlation, "intrus.csv", SENSOR_CSV));
        assertEquals(Reason.UNAVAILABLE, refusal.reason());
        assertEquals(0, datasetsNamed(orgA, "intrus.csv"));
        assertEquals(List.of(), auditOf(correlation));
        assertEquals(before, storedFiles());
    }

    @Test
    void aStoredFileThatIsAlteredMovedOrTruncatedIsRefused() throws Exception {
        var first = importAs(orgA, ownerA, UUID.randomUUID(), "a.csv", SENSOR_CSV);
        var second = importAs(orgA, ownerA, UUID.randomUUID(), "b.csv", SENSOR_CSV);
        try (var db = application()) {
            var a = versions.latest(db, orgA, first.dataset().id()).orElseThrow().content();
            var b = versions.latest(db, orgA, second.dataset().id()).orElseThrow().content();
            var objectA = new SegmentedAeadStore.ObjectId(orgA, a.datasetId(), a.id());
            var objectB = new SegmentedAeadStore.ObjectId(orgA, b.datasetId(), b.id());
            Path fileA = dataDir.resolve(a.storageRef());
            Path fileB = dataDir.resolve(b.storageRef());
            byte[] original = Files.readAllBytes(fileA);

            // Déplacé : le fichier de A mis à la place de celui de B (même contenu en clair !).
            Files.write(fileB, original);
            assertThrows(SegmentedAeadStore.CorruptedContentException.class,
                    () -> store.open(b.storageRef(), objectB, b.keyVersion()).readAllBytes());

            // Altéré : un seul bit changé.
            byte[] altered = original.clone();
            altered[altered.length - 20] ^= 0x01;
            Files.write(fileA, altered);
            assertThrows(SegmentedAeadStore.CorruptedContentException.class,
                    () -> store.open(a.storageRef(), objectA, a.keyVersion()).readAllBytes());

            // Tronqué : les 10 derniers octets supprimés.
            Files.write(fileA, java.util.Arrays.copyOf(original, original.length - 10));
            assertThrows(SegmentedAeadStore.CorruptedContentException.class,
                    () -> store.open(a.storageRef(), objectA, a.keyVersion()).readAllBytes());

            // Restauré : il se relit de nouveau.
            Files.write(fileA, original);
            try (var in = store.open(a.storageRef(), objectA, a.keyVersion())) {
                assertTrue(in.readAllBytes().length > 0);
            }
        }
    }
}
