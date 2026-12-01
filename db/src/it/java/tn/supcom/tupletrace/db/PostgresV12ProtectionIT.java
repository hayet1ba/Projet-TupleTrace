package tn.supcom.tupletrace.db;

import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.postgresql.ds.PGSimpleDataSource;
import tn.supcom.tupletrace.domain.dataset.AttributeRole;
import tn.supcom.tupletrace.domain.dataset.DataType;
import tn.supcom.tupletrace.domain.dataset.DatasetAttribute;
import tn.supcom.tupletrace.domain.dataset.DatasetSchemaDefinition;
import tn.supcom.tupletrace.domain.dataset.NewDataset;
import tn.supcom.tupletrace.domain.dataset.NewDatasetVersion;
import tn.supcom.tupletrace.domain.dataset.Sha256Digest;
import tn.supcom.tupletrace.domain.dataset.VersionKind;
import tn.supcom.tupletrace.domain.dataset.jdbc.DatasetRepository;
import tn.supcom.tupletrace.domain.dataset.jdbc.DatasetVersionRepository;

import java.math.BigDecimal;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.util.Arrays;
import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Migration V12 (tt.dataset_protection), sur la base PostgreSQL 17 jetable du profil postgres-it.
 * S'exécute après PostgresIT et PostgresV10DatasetsIT (ordre alphabétique imposé dans db/pom.xml) ;
 * lancé seul, il applique lui-même les migrations.
 *
 * <p>Les écritures applicatives passent par tt_app ; les organisations et comptes sont créés par
 * tt_migrator, propriétaire du schéma.
 */
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class PostgresV12ProtectionIT {
    private static final String REPORT = """
            {"tuples": 5, "selectedRows": 1, "watermarkRows": 1, "markedCells": 1, "skippedNullCells": 0,
             "columns": [{"attributeId": 3, "name": "temperature", "values": 5, "markedCells": 1, "changedCells": 1,
               "maxAbsoluteError": 0.01, "meanAbsoluteError": 0.01, "meanBefore": 20.75, "meanAfter": 20.752,
               "varianceBefore": 1.125, "varianceAfter": 1.1251}]}""";

    private static final String INSERT = "INSERT INTO tt.dataset_protection(id,organization_id,dataset_id,"
            + "source_version_id,protected_version_id,scheme_version,marking_key_version,gamma,source_sha256,"
            + "quality_report,created_by) VALUES (?,?,?,?,?,?,?,?,?,?::jsonb,?)";

    private final String url = required("TT_JDBC_URL");
    private final String migrationPassword = required("TT_MIGRATION_PASSWORD");
    private final String appPassword = required("TT_APP_PASSWORD");
    private final DatasetRepository datasets = new DatasetRepository();
    private final DatasetVersionRepository versions = new DatasetVersionRepository();

    private Flyway flyway;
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
        var connection = DriverManager.getConnection(url, "tt_app", appPassword);
        connection.setAutoCommit(false);
        return connection;
    }

    private static void execute(Connection connection, String sql, Object... values) throws SQLException {
        try (var statement = connection.prepareStatement(sql)) {
            bind(statement, values);
            statement.execute();
        }
    }

    private static String scalar(Connection connection, String sql, Object... values) throws SQLException {
        try (var query = connection.prepareStatement(sql)) {
            bind(query, values);
            try (var rows = query.executeQuery()) {
                assertTrue(rows.next(), sql);
                return rows.getString(1);
            }
        }
    }

    private static void bind(PreparedStatement statement, Object... values) throws SQLException {
        for (int i = 0; i < values.length; i++) {
            statement.setObject(i + 1, values[i]);
        }
    }

    /** Vérifie le SQLSTATE d'un refus, puis revient au point de sauvegarde pour continuer la transaction. */
    private static void expectSqlState(Connection connection, String state, String sql, Object... values)
            throws SQLException {
        var savepoint = connection.setSavepoint();
        var failure = assertThrows(SQLException.class, () -> execute(connection, sql, values), sql);
        connection.rollback(savepoint);
        assertEquals(state, failure.getSQLState(), sql + " " + Arrays.toString(values));
    }

    private static DatasetSchemaDefinition sensorSchema(int version) {
        return new DatasetSchemaDefinition(version, List.of(
                new DatasetAttribute(1, "record_id", DataType.INTEGER, null, null, AttributeRole.CLE, BigDecimal.ZERO, null),
                new DatasetAttribute(2, "sensor_id", DataType.CATEGORY, null, null, AttributeRole.INTERDIT, BigDecimal.ZERO, null),
                new DatasetAttribute(3, "temperature", DataType.DECIMAL, 5, 2, AttributeRole.ELIGIBLE,
                        new BigDecimal("0.05"), new BigDecimal("0.01"))));
    }

    private static byte[] randomBytes() {
        var bytes = new byte[32];
        new SecureRandom().nextBytes(bytes);
        return bytes;
    }

    /** Jeu importé : identifiant du jeu, version originale et son empreinte. */
    private record Imported(UUID dataset, UUID original, byte[] sha256) {}

    private Imported importDataset(Connection db, UUID organization, UUID author, String name, long rows)
            throws SQLException {
        UUID id = UUID.randomUUID();
        byte[] sha = randomBytes();
        datasets.insert(db, new NewDataset(id, organization, name, author));
        datasets.insertSchema(db, organization, id, sensorSchema(1));
        var original = new NewDatasetVersion(UUID.randomUUID(), organization, id, 1, 1, VersionKind.ORIGINAL, null,
                rows, Sha256Digest.of(sha), UUID.randomUUID(), 1, 1, author);
        versions.insert(db, original);
        return new Imported(id, original.id(), sha);
    }

    private UUID addVersion(Connection db, UUID organization, UUID dataset, int number, int schema, VersionKind kind,
                            UUID parent, long rows, UUID author) throws SQLException {
        var version = new NewDatasetVersion(UUID.randomUUID(), organization, dataset, number, schema, kind, parent,
                rows, Sha256Digest.of(randomBytes()), UUID.randomUUID(), 1, 1, author);
        versions.insert(db, version);
        return version.id();
    }

    /** Valeurs d'une protection valide, à modifier une par une dans les tests de refus. */
    private static Object[] protection(UUID organization, Imported imported, UUID protectedVersion, UUID author) {
        return new Object[] {UUID.randomUUID(), organization, imported.dataset(), imported.original(), protectedVersion,
                1, 1, 5, imported.sha256(), REPORT, author};
    }

    private static Object[] with(Object[] values, int index, Object value) {
        var copy = values.clone();
        copy[index] = value;
        return copy;
    }

    @BeforeAll
    void migrateAndCreateTwoOrganizations() throws SQLException {
        flyway = Flyway.configure().dataSource(url, "tt_migrator", migrationPassword)
                .defaultSchema("tt").createSchemas(false).cleanDisabled(true).load();
        flyway.migrate();
        try (var db = migrator()) {
            db.setAutoCommit(false);
            orgA = UUID.fromString(scalar(db, "INSERT INTO tt.organization(name) VALUES ('Protection A') RETURNING id"));
            orgB = UUID.fromString(scalar(db, "INSERT INTO tt.organization(name) VALUES ('Protection B') RETURNING id"));
            String user = "INSERT INTO tt.app_user(organization_id,email) VALUES (?,?) RETURNING id";
            ownerA = UUID.fromString(scalar(db, user, orgA, "protect-a-" + UUID.randomUUID() + "@example.invalid"));
            ownerB = UUID.fromString(scalar(db, user, orgB, "protect-b-" + UUID.randomUUID() + "@example.invalid"));
            db.commit();
        }
    }

    @Test
    void v12IsAppliedAfterV11() throws SQLException {
        var applied = Arrays.stream(flyway.info().applied())
                .filter(m -> m.getVersion() != null).map(m -> m.getVersion().getVersion()).toList();
        assertTrue(applied.contains("11") && applied.contains("12"), applied.toString());
        assertTrue(applied.indexOf("12") > applied.indexOf("11"));
        try (var db = migrator()) {
            assertEquals("tt.dataset_protection", scalar(db, "SELECT to_regclass('tt.dataset_protection')::text"));
        }
    }

    @Test
    void aProtectionIsReadBackIdenticallyAfterARestart() throws SQLException {
        Object[] written;
        try (var db = application()) {
            var imported = importDataset(db, orgA, ownerA, "protege.csv", 5);
            UUID protectedVersion = addVersion(db, orgA, imported.dataset(), 2, 1, VersionKind.PROTECTED,
                    imported.original(), 5, ownerA);
            written = protection(orgA, imported, protectedVersion, ownerA);
            execute(db, INSERT, written);
            db.commit();
        }

        // « Redémarrage » : nouvelle source de données, rien en mémoire.
        var restarted = new PGSimpleDataSource();
        restarted.setURL(url);
        restarted.setUser("tt_app");
        restarted.setPassword(appPassword);
        try (var db = restarted.getConnection();
             var query = db.prepareStatement("SELECT organization_id,dataset_id,source_version_id,protected_version_id,"
                     + "scheme_version,marking_key_version,gamma,source_sha256,quality_report = ?::jsonb,created_by,"
                     + "created_at IS NOT NULL FROM tt.dataset_protection WHERE id = ?")) {
            query.setString(1, REPORT);
            query.setObject(2, written[0]);
            try (var row = query.executeQuery()) {
                assertTrue(row.next());
                assertEquals(written[1], row.getObject(1));
                assertEquals(written[2], row.getObject(2));
                assertEquals(written[3], row.getObject(3));
                assertEquals(written[4], row.getObject(4));
                assertEquals(1, row.getInt(5));
                assertEquals(1, row.getInt(6));
                assertEquals(5, row.getInt(7));
                assertArrayEquals((byte[]) written[8], row.getBytes(8));
                assertTrue(row.getBoolean(9), "rapport de qualité identique");
                assertEquals(written[10], row.getObject(10));
                assertTrue(row.getBoolean(11));
                assertFalse(row.next());
            }
        }
    }

    @Test
    void aProtectionCannotMixOrganizations() throws SQLException {
        try (var db = application()) {
            var a = importDataset(db, orgA, ownerA, "a.csv", 5);
            UUID protectedA = addVersion(db, orgA, a.dataset(), 2, 1, VersionKind.PROTECTED, a.original(), 5, ownerA);
            var valid = protection(orgA, a, protectedA, ownerA);
            // Versions de A déclarées dans l'organisation B.
            expectSqlState(db, "23503", INSERT, with(with(valid, 1, orgB), 10, ownerB));
            // Auteur d'une autre organisation.
            expectSqlState(db, "23503", INSERT, with(valid, 10, ownerB));
            // Source d'un autre jeu, même organisation.
            var other = importDataset(db, orgA, ownerA, "autre.csv", 5);
            expectSqlState(db, "23503", INSERT, with(valid, 3, other.original()));
            // Version protégée de B rattachée au jeu de A.
            var b = importDataset(db, orgB, ownerB, "b.csv", 5);
            UUID protectedB = addVersion(db, orgB, b.dataset(), 2, 1, VersionKind.PROTECTED, b.original(), 5, ownerB);
            expectSqlState(db, "23503", INSERT, with(valid, 4, protectedB));
            assertDoesNotThrow(() -> execute(db, INSERT, valid));
            db.rollback();
        }
    }

    @Test
    void theTriggerChecksTheVersionsAndTheSourceDigest() throws SQLException {
        try (var db = application()) {
            var imported = importDataset(db, orgA, ownerA, "coherence.csv", 5);
            UUID dataset = imported.dataset();
            UUID good = addVersion(db, orgA, dataset, 2, 1, VersionKind.PROTECTED, imported.original(), 5, ownerA);
            var valid = protection(orgA, imported, good, ownerA);

            // La cible est une version ORIGINAL.
            UUID secondOriginal = addVersion(db, orgA, dataset, 3, 1, VersionKind.ORIGINAL, null, 5, ownerA);
            expectSqlState(db, "23514", INSERT, with(valid, 4, secondOriginal));
            // La source est une version PROTECTED (protection d'une protection).
            UUID derived = addVersion(db, orgA, dataset, 4, 1, VersionKind.PROTECTED, good, 5, ownerA);
            expectSqlState(db, "23514", INSERT, with(with(valid, 3, good), 4, derived));
            // La version protégée dérive d'une autre source.
            UUID otherParent = addVersion(db, orgA, dataset, 5, 1, VersionKind.PROTECTED, secondOriginal, 5, ownerA);
            expectSqlState(db, "23514", INSERT, with(valid, 4, otherParent));
            // Schéma différent.
            datasets.insertSchema(db, orgA, dataset, sensorSchema(2));
            UUID otherSchema = addVersion(db, orgA, dataset, 6, 2, VersionKind.PROTECTED, imported.original(), 5, ownerA);
            expectSqlState(db, "23514", INSERT, with(valid, 4, otherSchema));
            // Nombre de lignes différent.
            UUID otherRows = addVersion(db, orgA, dataset, 7, 1, VersionKind.PROTECTED, imported.original(), 4, ownerA);
            expectSqlState(db, "23514", INSERT, with(valid, 4, otherRows));
            // Le moteur n'a pas lu le contenu enregistré pour la source.
            expectSqlState(db, "23514", INSERT, with(valid, 8, randomBytes()));

            assertDoesNotThrow(() -> execute(db, INSERT, valid));
            db.rollback();
        }
    }

    @Test
    void checksRejectInvalidValues() throws SQLException {
        try (var db = application()) {
            var imported = importDataset(db, orgA, ownerA, "valeurs.csv", 5);
            UUID protectedVersion = addVersion(db, orgA, imported.dataset(), 2, 1, VersionKind.PROTECTED,
                    imported.original(), 5, ownerA);
            var valid = protection(orgA, imported, protectedVersion, ownerA);

            for (var invalid : List.of(
                    with(valid, 7, 1), with(valid, 7, 21),                              // gamma hors [2, 20]
                    with(valid, 5, 0), with(valid, 6, 0),                               // versions d'algorithme et de clé
                    with(valid, 8, new byte[31]),                                        // SHA-256 tronqué
                    with(valid, 9, "[]"), with(valid, 9, "42"),                         // rapport non objet
                    with(valid, 9, "{\"note\": \"" + "x".repeat(65536) + "\"}"),         // rapport trop gros
                    with(valid, 9, "{\"minBefore\": 1}"),                                // extrême à la racine
                    with(valid, 9, REPORT.replace("\"meanBefore\"", "\"maxBefore\": 21.5, \"meanBefore\"")),
                    with(valid, 9, REPORT.replace("\"meanAfter\"", "\"minAfter\": 19.0, \"meanAfter\"")),
                    with(valid, 9, REPORT.replace("\"varianceAfter\"", "\"maxAfter\": 22, \"varianceAfter\"")),
                    with(valid, 4, imported.original()))) {                             // source = cible
                expectSqlState(db, "23514", INSERT, invalid);
            }
            assertDoesNotThrow(() -> execute(db, INSERT, valid));
            db.rollback();
        }
    }

    @Test
    void historyIsAppendOnlyEvenForTheSchemaOwner() throws SQLException {
        try (var db = application()) {
            var imported = importDataset(db, orgA, ownerA, "historique.csv", 5);
            UUID protectedVersion = addVersion(db, orgA, imported.dataset(), 2, 1, VersionKind.PROTECTED,
                    imported.original(), 5, ownerA);
            execute(db, INSERT, protection(orgA, imported, protectedVersion, ownerA));
            db.commit();
        }
        try (var db = migrator()) {
            db.setAutoCommit(false);
            expectSqlState(db, "55000", "UPDATE tt.dataset_protection SET gamma = 6");
            expectSqlState(db, "55000", "DELETE FROM tt.dataset_protection");
            expectSqlState(db, "55000", "TRUNCATE tt.dataset_protection");
            db.rollback();
        }
    }

    @Test
    void theApplicationCanOnlyReadAndAdd() throws SQLException {
        try (var db = application()) {
            for (var privilege : List.of("SELECT", "INSERT")) {
                assertEquals("t", scalar(db, "SELECT has_table_privilege(current_user,'tt.dataset_protection',?)",
                        privilege), privilege);
            }
            for (var privilege : List.of("UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER")) {
                assertEquals("f", scalar(db, "SELECT has_table_privilege(current_user,'tt.dataset_protection',?)",
                        privilege), privilege);
            }
            for (var sql : List.of("UPDATE tt.dataset_protection SET gamma = 6", "DELETE FROM tt.dataset_protection",
                    "TRUNCATE tt.dataset_protection")) {
                expectSqlState(db, "42501", sql);
            }
            db.rollback();
        }
    }

    @Test
    void aProtectedVersionHasASingleOrigin() throws SQLException {
        try (var db = application()) {
            var imported = importDataset(db, orgA, ownerA, "unique.csv", 5);
            UUID first = addVersion(db, orgA, imported.dataset(), 2, 1, VersionKind.PROTECTED,
                    imported.original(), 5, ownerA);
            execute(db, INSERT, protection(orgA, imported, first, ownerA));
            expectSqlState(db, "23505", INSERT, protection(orgA, imported, first, ownerA));
            // Plusieurs protections d'une même source : autorisées par la base, limitées par le service.
            UUID second = addVersion(db, orgA, imported.dataset(), 3, 1, VersionKind.PROTECTED,
                    imported.original(), 5, ownerA);
            assertDoesNotThrow(() -> execute(db, INSERT, protection(orgA, imported, second, ownerA)));
            db.rollback();
        }
    }
}
