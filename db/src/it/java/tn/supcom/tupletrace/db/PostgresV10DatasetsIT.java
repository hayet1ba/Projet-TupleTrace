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
import tn.supcom.tupletrace.domain.dataset.DatasetStatus;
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
import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Migration V10 et dépôts JDBC des jeux de données, sur la base PostgreSQL 17 jetable du profil
 * postgres-it. S'exécute après PostgresIT (ordre alphabétique imposé dans db/pom.xml) ; lancé seul,
 * il applique lui-même les migrations (Flyway ne rejoue rien de déjà appliqué).
 *
 * <p>Les écritures applicatives passent par tt_app, le compte réellement utilisé par WildFly ; les
 * données de départ (organisations, comptes) sont créées par tt_migrator, propriétaire du schéma.
 */
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class PostgresV10DatasetsIT {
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
        assertEquals(state, failure.getSQLState(), sql);
    }

    private static void expectSqlState(Connection connection, String state, SqlWork work) throws SQLException {
        var savepoint = connection.setSavepoint();
        var failure = assertThrows(SQLException.class, work::run);
        connection.rollback(savepoint);
        assertEquals(state, failure.getSQLState());
    }

    @FunctionalInterface
    private interface SqlWork {
        void run() throws SQLException;
    }

    private static DatasetSchemaDefinition sensorSchema() {
        return new DatasetSchemaDefinition(1, List.of(
                new DatasetAttribute(1, "record_id", DataType.INTEGER, null, null, AttributeRole.CLE, BigDecimal.ZERO, null),
                new DatasetAttribute(2, "sensor_id", DataType.CATEGORY, null, null, AttributeRole.INTERDIT, BigDecimal.ZERO, null),
                new DatasetAttribute(3, "temperature", DataType.DECIMAL, 5, 2, AttributeRole.ELIGIBLE,
                        new BigDecimal("0.05"), new BigDecimal("0.01"))));
    }

    private static Sha256Digest randomDigest() {
        var bytes = new byte[32];
        new SecureRandom().nextBytes(bytes);
        return Sha256Digest.of(bytes);
    }

    private static NewDatasetVersion original(UUID organization, UUID dataset, UUID author, long rows) {
        return new NewDatasetVersion(UUID.randomUUID(), organization, dataset, 1, 1, VersionKind.ORIGINAL, null,
                rows, randomDigest(), UUID.randomUUID(), 1, 1, author);
    }

    /** Ce que fera l'import de l'étape 2 : jeu, schéma et version originale, sur une même connexion. */
    private UUID importDataset(Connection connection, UUID organization, UUID author, String name, long rows)
            throws SQLException {
        UUID id = UUID.randomUUID();
        datasets.insert(connection, new NewDataset(id, organization, name, author));
        datasets.insertSchema(connection, organization, id, sensorSchema());
        versions.insert(connection, original(organization, id, author, rows));
        return id;
    }

    @BeforeAll
    void migrateAndCreateTwoOrganizations() throws SQLException {
        flyway = Flyway.configure().dataSource(url, "tt_migrator", migrationPassword)
                .defaultSchema("tt").createSchemas(false).cleanDisabled(true).load();
        flyway.migrate();
        try (var db = migrator()) {
            db.setAutoCommit(false);
            orgA = UUID.fromString(scalar(db, "INSERT INTO tt.organization(name) VALUES ('Labo A') RETURNING id"));
            orgB = UUID.fromString(scalar(db, "INSERT INTO tt.organization(name) VALUES ('Labo B') RETURNING id"));
            String user = "INSERT INTO tt.app_user(organization_id,email) VALUES (?,?) RETURNING id";
            ownerA = UUID.fromString(scalar(db, user, orgA, "owner-a-" + UUID.randomUUID() + "@example.invalid"));
            ownerB = UUID.fromString(scalar(db, user, orgB, "owner-b-" + UUID.randomUUID() + "@example.invalid"));
            db.commit();
        }
    }

    @Test
    void v10IsAppliedAfterV9() throws SQLException {
        var applied = java.util.Arrays.stream(flyway.info().applied())
                .filter(m -> m.getVersion() != null).map(m -> m.getVersion().getVersion()).toList();
        assertTrue(applied.contains("9") && applied.contains("10"), applied.toString());
        assertTrue(applied.indexOf("10") > applied.indexOf("9"));
        try (var db = migrator()) {
            for (var table : List.of("dataset", "dataset_schema", "dataset_attribute", "dataset_version")) {
                assertEquals("tt." + table, scalar(db, "SELECT to_regclass(?)::text", "tt." + table));
            }
        }
    }

    @Test
    void writtenDataIsReadBackIdenticallyAfterARestart() throws SQLException {
        // Écriture : une connexion tt_app, une transaction, puis fermeture complète.
        UUID id = UUID.randomUUID();
        var version = original(orgA, id, ownerA, 3_000);
        tn.supcom.tupletrace.domain.dataset.Dataset written;
        try (var db = application()) {
            written = datasets.insert(db, new NewDataset(id, orgA, "mesures_capteurs.csv", ownerA));
            datasets.insertSchema(db, orgA, id, sensorSchema());
            versions.insert(db, version);
            db.commit();
        }
        assertEquals(DatasetStatus.IMPORTED, written.status());

        // « Redémarrage » : nouvelle source de données, nouvelles instances de dépôts, rien en mémoire.
        var restarted = new PGSimpleDataSource();
        restarted.setURL(url);
        restarted.setUser("tt_app");
        restarted.setPassword(appPassword);
        var freshDatasets = new DatasetRepository();
        var freshVersions = new DatasetVersionRepository();
        try (var db = restarted.getConnection()) {
            assertEquals(written, freshDatasets.find(db, orgA, id).orElseThrow());
            assertEquals(sensorSchema(), freshDatasets.findSchema(db, orgA, id, 1).orElseThrow());
            var summary = freshDatasets.findSummary(db, orgA, id).orElseThrow();
            assertEquals(1, summary.latestVersion());
            assertEquals(3_000, summary.rowCount());
            assertTrue(freshDatasets.listSummaries(db, orgA, DatasetRepository.MAX_LIST).contains(summary));
            var reread = freshVersions.latest(db, orgA, id).orElseThrow();
            assertEquals(version, reread.content(), "empreinte, nom de fichier et versions identiques");
            assertEquals(reread, freshVersions.find(db, orgA, version.id()).orElseThrow());
        }
    }

    @Test
    void anotherOrganizationCannotSeeTheDataset() throws SQLException {
        try (var db = application()) {
            UUID id = importDataset(db, orgA, ownerA, "prive-a.csv", 10);
            var versionId = versions.latest(db, orgA, id).orElseThrow().content().id();
            db.commit();

            assertTrue(datasets.find(db, orgB, id).isEmpty());
            assertTrue(datasets.findSummary(db, orgB, id).isEmpty());
            assertTrue(datasets.findSchema(db, orgB, id, 1).isEmpty());
            assertTrue(versions.find(db, orgB, versionId).isEmpty());
            assertTrue(versions.latest(db, orgB, id).isEmpty());
            assertTrue(datasets.listSummaries(db, orgB, DatasetRepository.MAX_LIST).stream()
                    .noneMatch(s -> s.dataset().id().equals(id)));
            assertTrue(datasets.findSummary(db, orgA, id).isPresent(), "visible dans sa propre organisation");
        }
    }

    @Test
    void theAuthorMustBelongToTheOrganization() throws SQLException {
        try (var db = application()) {
            expectSqlState(db, "23503", () -> datasets.insert(db,
                    new NewDataset(UUID.randomUUID(), orgA, "intrus.csv", ownerB)));
            UUID id = importDataset(db, orgA, ownerA, "auteur.csv", 1);
            expectSqlState(db, "23503", () -> versions.insert(db, new NewDatasetVersion(UUID.randomUUID(), orgA, id,
                    2, 1, VersionKind.ORIGINAL, null, 1, randomDigest(), UUID.randomUUID(), 1, 1, ownerB)));
            db.rollback();
        }
    }

    @Test
    void childRowsCannotPointToAnotherOrganizationsDataset() throws SQLException {
        try (var db = application()) {
            UUID id = importDataset(db, orgA, ownerA, "parent.csv", 5);
            var parent = versions.latest(db, orgA, id).orElseThrow().content();

            // Schéma et version rattachés au jeu de A mais déclarés dans l'organisation B.
            expectSqlState(db, "23503", () -> datasets.insertSchema(db, orgB, id,
                    new DatasetSchemaDefinition(2, sensorSchema().attributes())));
            expectSqlState(db, "23503", () -> versions.insert(db, new NewDatasetVersion(UUID.randomUUID(), orgB, id,
                    2, 1, VersionKind.ORIGINAL, null, 1, randomDigest(), UUID.randomUUID(), 1, 1, ownerB)));
            // Version protégée dont la parente appartient à un autre jeu.
            UUID other = importDataset(db, orgA, ownerA, "autre.csv", 5);
            expectSqlState(db, "23503", () -> versions.insert(db, new NewDatasetVersion(UUID.randomUUID(), orgA, other,
                    2, 1, VersionKind.PROTECTED, parent.id(), 5, randomDigest(), UUID.randomUUID(), 1, 1, ownerA)));
            // La même chose avec la bonne parente est acceptée.
            assertDoesNotThrow(() -> versions.insert(db, new NewDatasetVersion(UUID.randomUUID(), orgA, id,
                    2, 1, VersionKind.PROTECTED, parent.id(), 5, randomDigest(), UUID.randomUUID(), 1, 1, ownerA)));
            assertEquals(2, datasets.findSummary(db, orgA, id).orElseThrow().latestVersion());
            db.rollback();
        }
    }

    @Test
    void databaseRejectsMetadataThatCannotBeMappedToJava() throws SQLException {
        try (var db = application()) {
            UUID id = importDataset(db, orgA, ownerA, "attributs.csv", 1);
            String insert = """
                    INSERT INTO tt.dataset_attribute(organization_id,dataset_id,schema_version,attribute_id,
                        name,data_type,decimal_precision,decimal_scale,role,tolerance,step)
                    VALUES (?,?,1,4,'reserve',?,?,?,?,?::numeric,?::numeric)
                    """;
            expectSqlState(db, "23514", insert, orgA, id, "TEXT", null, 0, "INTERDIT", "0", null);
            expectSqlState(db, "23514", insert, orgA, id, "INTEGER", 5, null, "INTERDIT", "0", null);
            expectSqlState(db, "23514", insert, orgA, id, "DECIMAL", 5, null, "INTERDIT", "0", null);
            for (String nonFinite : List.of("NaN", "Infinity", "-Infinity")) {
                expectSqlState(db, "23514", insert, orgA, id, "INTEGER", null, null, "ELIGIBLE", nonFinite, "1");
                expectSqlState(db, "23514", insert, orgA, id, "INTEGER", null, null, "ELIGIBLE", nonFinite, nonFinite);
            }
            execute(db, insert, orgA, id, "DECIMAL", 5, 2, "ELIGIBLE", "0.05", "0.01");
            assertEquals(new BigDecimal("0.01"), datasets.findSchema(db, orgA, id, 1).orElseThrow()
                    .attributes().getLast().step());
            db.rollback();
        }
        try (var db = application()) {
            assertEquals("0", scalar(db, "SELECT count(*) FROM tt.dataset WHERE organization_id=? AND name=?",
                    orgA, "attributs.csv"));
        }
    }

    @Test
    void databaseChecksBackUpTheDomainRules() throws SQLException {
        try (var db = application()) {
            UUID id = importDataset(db, orgA, ownerA, "regles.csv", 1);
            execute(db, "INSERT INTO tt.dataset_schema(organization_id,dataset_id,schema_version) VALUES (?,?,2)", orgA, id);
            String attribute = "INSERT INTO tt.dataset_attribute(organization_id,dataset_id,schema_version,attribute_id,"
                    + "name,data_type,decimal_precision,decimal_scale,role,tolerance,step) VALUES (?,?,2,?,?,?,?,?,?,?,?)";
            // SQL brut, sans passer par le modèle Java : la base refuse seule.
            expectSqlState(db, "23514", attribute, orgA, id, 1, "t", "DECIMAL", 5, 2, "ELIGIBLE", new BigDecimal("0.01"), new BigDecimal("0.02"));
            expectSqlState(db, "23514", attribute, orgA, id, 1, "t", "TEXT", null, null, "ELIGIBLE", BigDecimal.ONE, BigDecimal.ONE);
            expectSqlState(db, "23514", attribute, orgA, id, 1, "id", "INTEGER", null, null, "CLE", BigDecimal.ONE, null);
            expectSqlState(db, "23514", attribute, orgA, id, 1, "t", "DECIMAL", 19, 2, "INTERDIT", BigDecimal.ZERO, null);
            expectSqlState(db, "23514", attribute, orgA, id, 1, " t", "TEXT", null, null, "INTERDIT", BigDecimal.ZERO, null);
            execute(db, attribute, orgA, id, 1, "Temperature", "TEXT", null, null, "INTERDIT", BigDecimal.ZERO, null);
            expectSqlState(db, "23505", attribute, orgA, id, 2, "temperature", "TEXT", null, null, "INTERDIT", BigDecimal.ZERO, null);

            String version = "INSERT INTO tt.dataset_version(id,organization_id,dataset_id,version_no,schema_version,kind,"
                    + "row_count,content_sha256,storage_ref,key_version,format_version,created_by) VALUES (?,?,?,2,1,'ORIGINAL',?,?,?,1,1,?)";
            String ref = UUID.randomUUID() + ".ttseg";
            expectSqlState(db, "23514", version, UUID.randomUUID(), orgA, id, 1, new byte[32], "../../etc/passwd", ownerA);
            expectSqlState(db, "23514", version, UUID.randomUUID(), orgA, id, 1, new byte[31], ref, ownerA);
            expectSqlState(db, "23514", version, UUID.randomUUID(), orgA, id, 1_000_001, new byte[32], ref, ownerA);
            expectSqlState(db, "23514", "INSERT INTO tt.dataset(id,organization_id,name,created_by) VALUES (?,?,?,?)",
                    UUID.randomUUID(), orgA, "nom\u0007avec contrôle", ownerA);
            db.rollback();
        }
    }

    @Test
    void theApplicationCanOnlyReadAddAndChangeTheStatus() throws SQLException {
        try (var db = application()) {
            UUID id = importDataset(db, orgA, ownerA, "droits.csv", 1);
            db.commit();
            for (String sql : List.of(
                    "DELETE FROM tt.dataset", "UPDATE tt.dataset SET name = 'renomme.csv'", "TRUNCATE tt.dataset CASCADE",
                    "UPDATE tt.dataset_version SET row_count = 0", "DELETE FROM tt.dataset_version",
                    "DELETE FROM tt.dataset_attribute", "UPDATE tt.dataset_attribute SET tolerance = 1",
                    "DELETE FROM tt.dataset_schema")) {
                expectSqlState(db, "42501", sql);
            }
            db.rollback();
        }
        // Même le propriétaire du schéma ne peut pas réécrire l'historique : les triggers l'en empêchent.
        try (var db = migrator()) {
            db.setAutoCommit(false);
            expectSqlState(db, "55000", "UPDATE tt.dataset_version SET row_count = 0");
            expectSqlState(db, "55000", "DELETE FROM tt.dataset_attribute");
            expectSqlState(db, "55000", "UPDATE tt.dataset_schema SET schema_version = schema_version");
            expectSqlState(db, "55000", "UPDATE tt.dataset SET name = 'renomme.csv' WHERE organization_id = ?", orgA);
            db.rollback();
        }
    }

    @Test
    void statusOnlyMovesForwardAndOnce() throws SQLException {
        try (var db = application()) {
            UUID id = importDataset(db, orgA, ownerA, "statut.csv", 1);
            assertTrue(datasets.changeStatus(db, orgA, id, DatasetStatus.IMPORTED, DatasetStatus.PROTECTED));
            assertFalse(datasets.changeStatus(db, orgA, id, DatasetStatus.IMPORTED, DatasetStatus.FAILED),
                    "le statut n'est plus IMPORTED : la seconde transition échoue");
            assertFalse(datasets.changeStatus(db, orgB, id, DatasetStatus.IMPORTED, DatasetStatus.PROTECTED),
                    "une autre organisation ne peut pas changer le statut");
            assertEquals(DatasetStatus.PROTECTED, datasets.find(db, orgA, id).orElseThrow().status());
            assertThrows(IllegalArgumentException.class,
                    () -> datasets.changeStatus(db, orgA, id, DatasetStatus.PROTECTED, DatasetStatus.IMPORTED));
            // En SQL brut, la base refuse aussi un retour en arrière ou une transition vers le même statut.
            expectSqlState(db, "23514", "UPDATE tt.dataset SET status = 'IMPORTED' WHERE id = ?", id);
            UUID other = importDataset(db, orgA, ownerA, "statut-2.csv", 1);
            expectSqlState(db, "23514", "UPDATE tt.dataset SET status = 'IMPORTED' WHERE id = ?", other);
            db.rollback();
        }
    }

    @Test
    void theCallerOwnsTheTransaction() throws SQLException {
        UUID id;
        try (var db = application()) {
            id = importDataset(db, orgA, ownerA, "annule.csv", 1);
            assertTrue(datasets.find(db, orgA, id).isPresent(), "visible dans sa propre transaction");
            db.rollback();
        }
        try (var db = application()) {
            assertTrue(datasets.find(db, orgA, id).isEmpty(), "rien ne reste après un rollback");
            assertTrue(versions.latest(db, orgA, id).isEmpty());
        }
    }

    @Test
    void listIsBoundedOrderedAndHidesDatasetsWithoutContent() throws SQLException {
        try (var db = application()) {
            UUID first = importDataset(db, orgB, ownerB, "premier.csv", 1);
            UUID second = importDataset(db, orgB, ownerB, "second.csv", 2);
            UUID empty = UUID.randomUUID();
            datasets.insert(db, new NewDataset(empty, orgB, "sans-contenu.csv", ownerB));

            var latestTwo = datasets.listSummaries(db, orgB, 2);
            assertEquals(2, latestTwo.size());
            assertEquals(second, latestTwo.getFirst().dataset().id(), "le plus récent d'abord");
            assertEquals(first, latestTwo.get(1).dataset().id());
            assertTrue(datasets.find(db, orgB, empty).isPresent());
            assertTrue(datasets.findSummary(db, orgB, empty).isEmpty(), "un jeu sans version n'est pas listé");
            assertThrows(IllegalArgumentException.class, () -> datasets.listSummaries(db, orgB, 0));
            assertThrows(IllegalArgumentException.class,
                    () -> datasets.listSummaries(db, orgB, DatasetRepository.MAX_LIST + 1));
            db.rollback();
        }
    }
}
