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
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Migration V14 (destinataires, distributions, copies), sur la base PostgreSQL 17 jetable du profil
 * postgres-it. S'exécute après PostgresIT, PostgresV10DatasetsIT et PostgresV12ProtectionIT (ordre
 * alphabétique imposé dans db/pom.xml) ; lancé seul, il applique lui-même les migrations.
 *
 * <p>Les écritures applicatives passent par tt_app ; comptes, rôles et organisations sont créés par
 * tt_migrator. Chaque test travaille sur son propre jeu, pour que la limite par jeu reste indépendante.
 */
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class PostgresV14DistributionIT {
    private static final int DESTINATAIRES = 32;

    private final String url = required("TT_JDBC_URL");
    private final String migrationPassword = required("TT_MIGRATION_PASSWORD");
    private final String appPassword = required("TT_APP_PASSWORD");
    private final DatasetRepository datasets = new DatasetRepository();
    private final DatasetVersionRepository versions = new DatasetVersionRepository();

    private Flyway flyway;
    private UUID orgA;
    private UUID orgB;
    private UUID managerA;
    private UUID ownerA;
    private UUID owner2A;
    private UUID dualA;
    private UUID plainA;
    private UUID suspendedManagerA;
    private UUID managerB;
    private UUID ownerB;
    private UUID destB;
    private final List<UUID> destA = new ArrayList<>();
    /** Profil destinataire ACTIVE de chaque compte destA, créé une fois pour la classe. */
    private final List<UUID> profileA = new ArrayList<>();
    private UUID profileB;
    private UUID registryKeyA;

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
        assertEquals(state, failure.getSQLState(), sql + " " + Arrays.toString(values) + " : " + failure.getMessage());
    }

    /**
     * TRUNCATE d'une table référencée par une clé étrangère : PostgreSQL le refuse lui-même (0A000) avant
     * d'exécuter notre déclencheur d'ajout seul (55000). Les deux codes protègent la table ; on vérifie en
     * plus qu'elle contenait des lignes et qu'elle les contient toujours.
     */
    private static void expectTruncateRefused(Connection connection, String sql, String table) throws SQLException {
        String count = "SELECT count(*) FROM " + table; // noms de tables constants du test
        long before = Long.parseLong(scalar(connection, count));
        assertTrue(before > 0, table + " doit contenir des lignes pour que le test ait un sens");
        var savepoint = connection.setSavepoint();
        var failure = assertThrows(SQLException.class, () -> execute(connection, sql), sql);
        connection.rollback(savepoint);
        assertTrue(List.of("55000", "0A000").contains(failure.getSQLState()),
                sql + " : SQLSTATE " + failure.getSQLState() + " : " + failure.getMessage());
        assertEquals(before, Long.parseLong(scalar(connection, count)), table + " a gardé ses lignes");
    }

    private static byte[] randomBytes(int length) {
        var bytes = new byte[length];
        new SecureRandom().nextBytes(bytes);
        return bytes;
    }

    // ------------------------------------------------------------------ données de départ (tt_migrator)

    private static UUID user(Connection db, UUID organization, String status, String... roles) throws SQLException {
        UUID id = UUID.fromString(scalar(db, "INSERT INTO tt.app_user(organization_id,email,status) VALUES (?,?,?) RETURNING id",
                organization, "dist-" + UUID.randomUUID() + "@example.invalid", status));
        for (var role : roles) {
            execute(db, "INSERT INTO tt.role_assignment(organization_id,user_id,role_name) VALUES (?,?,?)",
                    organization, id, role);
        }
        return id;
    }

    private UUID newUser(UUID organization, String status, String... roles) throws SQLException {
        try (var db = migrator()) {
            return user(db, organization, status, roles);
        }
    }

    private static DatasetSchemaDefinition sensorSchema() {
        return new DatasetSchemaDefinition(1, List.of(
                new DatasetAttribute(1, "record_id", DataType.INTEGER, null, null, AttributeRole.CLE, BigDecimal.ZERO, null),
                new DatasetAttribute(2, "temperature", DataType.DECIMAL, 5, 2, AttributeRole.ELIGIBLE,
                        new BigDecimal("0.05"), new BigDecimal("0.01"))));
    }

    /** Jeu protégé : identifiant, version ORIGINAL, version PROTECTED. */
    private record Protected(UUID dataset, UUID original, UUID protectedVersion) {}

    private Protected protectedDataset(UUID organization, UUID author) throws SQLException {
        try (var db = application()) {
            UUID id = UUID.randomUUID();
            datasets.insert(db, new NewDataset(id, organization, "distribution-" + id + ".csv", author));
            datasets.insertSchema(db, organization, id, sensorSchema());
            var original = new NewDatasetVersion(UUID.randomUUID(), organization, id, 1, 1, VersionKind.ORIGINAL, null,
                    100, Sha256Digest.of(randomBytes(32)), UUID.randomUUID(), 1, 1, author);
            versions.insert(db, original);
            var protectedVersion = new NewDatasetVersion(UUID.randomUUID(), organization, id, 2, 1, VersionKind.PROTECTED,
                    original.id(), 100, Sha256Digest.of(randomBytes(32)), UUID.randomUUID(), 1, 1, author);
            versions.insert(db, protectedVersion);
            db.commit();
            return new Protected(id, original.id(), protectedVersion.id());
        }
    }

    // ------------------------------------------------------------------ écritures applicatives (tt_app)

    private static final String RECIPIENT = "INSERT INTO tt.recipient(id,organization_id,user_id,purpose,valid_until,created_by)"
            + " VALUES (?,?,?,?,statement_timestamp() + interval '30 days',?)";
    private static final String DISTRIBUTION = "INSERT INTO tt.distribution(id,organization_id,dataset_id,version_id,prepared_by)"
            + " VALUES (?,?,?,?,?)";
    private static final String PLAN = "INSERT INTO tt.distribution_recipient(organization_id,distribution_id,recipient_id,quota)"
            + " VALUES (?,?,?,?)";
    private static final String COPY = "INSERT INTO tt.distribution_copy(id,organization_id,distribution_id,recipient_id,"
            + "dataset_id,source_version_id,row_count,content_sha256,storage_ref,key_version,format_version,"
            + "scheme_version,marking_key_version) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)";
    private static final String VALIDATE = "UPDATE tt.distribution SET state = 'VALIDATED', validated_by = ? WHERE id = ?";
    private static final String CANCEL = "UPDATE tt.distribution SET state = 'FAILED', failure_code = ?, ended_by = ? WHERE id = ?";
    private static final String REVOKE = "UPDATE tt.distribution SET state = 'REVOKED', ended_by = ? WHERE id = ?";

    private static UUID recipient(Connection db, UUID organization, UUID user, UUID creator) throws SQLException {
        UUID id = UUID.randomUUID();
        execute(db, RECIPIENT, id, organization, user, "Étude de calibration des capteurs", creator);
        return id;
    }

    private static UUID distribution(Connection db, UUID organization, Protected dataset, UUID preparer) throws SQLException {
        UUID id = UUID.randomUUID();
        execute(db, DISTRIBUTION, id, organization, dataset.dataset(), dataset.protectedVersion(), preparer);
        return id;
    }

    private static Object[] copyValues(UUID organization, UUID distribution, UUID recipient, Protected dataset) {
        return new Object[] {UUID.randomUUID(), organization, distribution, recipient, dataset.dataset(),
                dataset.protectedVersion(), 100L, randomBytes(32), UUID.randomUUID() + ".ttseg", 1, 1, 1, 2};
    }

    /** Copie, puis (depuis V16) son entrée de registre signée, sans laquelle VALIDATED est refusé. */
    private UUID copy(Connection db, UUID organization, UUID distribution, UUID recipient, Protected dataset)
            throws SQLException {
        var values = copyValues(organization, distribution, recipient, dataset);
        execute(db, COPY, values);
        register(db, organization, (UUID) values[0]);
        return (UUID) values[0];
    }

    private static final String SIGN = "INSERT INTO tt.registry_signature(organization_id,sequence_no,key_id,signature)"
            + " VALUES (?,?,?,?)";

    /** V16 : entrée COPY_ISSUED écrite par la base, signée (signature factice : la base n'en vérifie que la clé). */
    private void register(Connection db, UUID organization, UUID copy) throws SQLException {
        long entry = Long.parseLong(scalar(db, "SELECT sequence_no FROM tt.append_registry_copy(?,?,?)",
                organization, copy, managerA));
        execute(db, SIGN, organization, entry, registryKeyA, randomBytes(64));
    }

    /** V16 : entrée DISTRIBUTION_REVOKED signée, exigée avant VALIDATED -> REVOKED. */
    private void recordRevocation(Connection db, UUID distribution, UUID owner) throws SQLException {
        long entry = Long.parseLong(scalar(db, "SELECT sequence_no FROM tt.append_registry_revocation(?,?,?)",
                orgA, distribution, owner));
        execute(db, SIGN, orgA, entry, registryKeyA, randomBytes(64));
    }

    private static Object[] with(Object[] values, int index, Object value) {
        var copy = values.clone();
        copy[index] = value;
        return copy;
    }

    @BeforeAll
    void migrateAndCreateAccounts() throws SQLException {
        flyway = Flyway.configure().dataSource(url, "tt_migrator", migrationPassword)
                .defaultSchema("tt").createSchemas(false).cleanDisabled(true).load();
        flyway.migrate();
        try (var db = migrator()) {
            db.setAutoCommit(false);
            String org = "INSERT INTO tt.organization(name,status) VALUES (?, 'ACTIVE') RETURNING id";
            orgA = UUID.fromString(scalar(db, org, "Distribution A"));
            orgB = UUID.fromString(scalar(db, org, "Distribution B"));
            managerA = user(db, orgA, "ACTIVE", "GESTIONNAIRE");
            ownerA = user(db, orgA, "ACTIVE", "PROPRIETAIRE");
            owner2A = user(db, orgA, "ACTIVE", "PROPRIETAIRE");
            dualA = user(db, orgA, "ACTIVE", "GESTIONNAIRE", "PROPRIETAIRE");
            plainA = user(db, orgA, "ACTIVE");
            suspendedManagerA = user(db, orgA, "SUSPENDED", "GESTIONNAIRE");
            for (int i = 0; i < DESTINATAIRES; i++) {
                destA.add(user(db, orgA, "ACTIVE", "DESTINATAIRE"));
            }
            managerB = user(db, orgB, "ACTIVE", "GESTIONNAIRE");
            ownerB = user(db, orgB, "ACTIVE", "PROPRIETAIRE");
            destB = user(db, orgB, "ACTIVE", "DESTINATAIRE");
            // Depuis V16 : clé REGISTRY active, pour signer les entrées de registre des copies.
            registryKeyA = UUID.fromString(scalar(db, "INSERT INTO tt.signing_key_version"
                    + "(organization_id,purpose,version,store_alias,status) VALUES (?, 'REGISTRY', 1, ?, 'ACTIVE')"
                    + " RETURNING key_id", orgA, "registry-" + UUID.randomUUID()));
            db.commit();
        }
        try (var db = application()) {
            for (var user : destA) {
                profileA.add(recipient(db, orgA, user, managerA));
            }
            profileB = recipient(db, orgB, destB, managerB);
            db.commit();
        }
    }

    // ------------------------------------------------------------------ tests

    @Test
    void v14IsAppliedAfterV13() throws SQLException {
        var applied = Arrays.stream(flyway.info().applied())
                .filter(m -> m.getVersion() != null).map(m -> m.getVersion().getVersion()).toList();
        assertTrue(applied.contains("13") && applied.contains("14"), applied.toString());
        assertTrue(applied.indexOf("14") > applied.indexOf("13"));
        try (var db = migrator()) {
            for (var table : List.of("recipient", "distribution", "distribution_recipient", "distribution_copy")) {
                assertEquals("tt." + table, scalar(db, "SELECT to_regclass(?)::text", "tt." + table));
            }
        }
        try (var db = application()) {
            assertEquals("30", scalar(db, "SELECT tt.distribution_max_recipients_per_dataset()"), "constante unique");
        }
    }

    @Test
    void aValidatedDistributionIsReadBackIdenticallyAfterARestart() throws SQLException {
        var dataset = protectedDataset(orgA, ownerA);
        UUID dist;
        Object[] copy;
        try (var db = application()) {
            dist = distribution(db, orgA, dataset, managerA);
            execute(db, PLAN, orgA, dist, profileA.get(0), 3);
            copy = copyValues(orgA, dist, profileA.get(0), dataset);
            execute(db, COPY, copy);
            register(db, orgA, (UUID) copy[0]);
            execute(db, VALIDATE, ownerA, dist);
            db.commit();
        }

        var restarted = new PGSimpleDataSource();
        restarted.setURL(url);
        restarted.setUser("tt_app");
        restarted.setPassword(appPassword);
        try (var db = restarted.getConnection()) {
            try (var query = db.prepareStatement("SELECT state, dataset_id, version_id, prepared_by, validated_by,"
                    + " prepared_at IS NOT NULL, validated_at >= prepared_at, ended_by, ended_at, failure_code"
                    + " FROM tt.distribution WHERE id = ? AND organization_id = ?")) {
                bind(query, dist, orgA);
                try (var row = query.executeQuery()) {
                    assertTrue(row.next());
                    assertEquals("VALIDATED", row.getString(1));
                    assertEquals(dataset.dataset(), row.getObject(2));
                    assertEquals(dataset.protectedVersion(), row.getObject(3));
                    assertEquals(managerA, row.getObject(4));
                    assertEquals(ownerA, row.getObject(5));
                    assertTrue(row.getBoolean(6));
                    assertTrue(row.getBoolean(7), "horodatage posé par la base");
                    assertNull(row.getObject(8));
                    assertNull(row.getObject(9));
                    assertNull(row.getObject(10));
                }
            }
            assertEquals("3", scalar(db, "SELECT quota FROM tt.distribution_recipient WHERE distribution_id = ?", dist));
            try (var query = db.prepareStatement("SELECT organization_id, distribution_id, recipient_id, dataset_id,"
                    + " source_version_id, row_count, content_sha256, storage_ref, key_version, format_version,"
                    + " scheme_version, marking_key_version FROM tt.distribution_copy WHERE id = ?")) {
                bind(query, copy[0]);
                try (var row = query.executeQuery()) {
                    assertTrue(row.next());
                    for (int column = 1; column <= 5; column++) {
                        assertEquals(copy[column], row.getObject(column), "colonne " + column);
                    }
                    assertEquals(100L, row.getLong(6));
                    assertArrayEquals((byte[]) copy[7], row.getBytes(7));
                    assertEquals(copy[8], row.getString(8));
                    for (int column = 9; column <= 12; column++) {
                        assertEquals(copy[column], row.getInt(column), "colonne " + column);
                    }
                }
            }
            assertEquals("ACTIVE", scalar(db, "SELECT status FROM tt.recipient WHERE id = ?", profileA.get(0)));
            // Aucune colonne de sous-clé : de quoi la redériver, sans la stocker (SR-CON-05).
            assertEquals("0", scalar(db, "SELECT count(*) FROM information_schema.columns WHERE table_schema = 'tt'"
                    + " AND table_name = 'distribution_copy' AND (column_name LIKE '%key' OR column_name LIKE '%secret%')"));
        }
    }

    @Test
    void documentedInventoryProtectsVersionsAndCopiesEvenAfterRevocation() throws Exception {
        var dataset = protectedDataset(orgA, ownerA);
        UUID dist;
        UUID copy;
        try (var db = application()) {
            dist = distribution(db, orgA, dataset, managerA);
            execute(db, PLAN, orgA, dist, profileA.get(0), 2);
            copy = copy(db, orgA, dist, profileA.get(0), dataset);
            execute(db, VALIDATE, ownerA, dist);
            db.commit();
        }

        // Run the operator's query verbatim except for the bound fixture list.
        String guide = java.nio.file.Files.readString(java.nio.file.Path.of("../ops/datasets/README.md"))
                .replace("\r\n", "\n");
        String section = guide.split("## Inventaire en lecture seule", 2)[1];
        String query = section.split("```sql\n", 2)[1].split("```", 2)[0];
        String example = "VALUES ('00000000-0000-0000-0000-000000000000.ttseg', FALSE)";
        assertTrue(query.contains(example));
        String sql = query.replace(example, "VALUES (?,TRUE), (?,TRUE), (?,TRUE), (?,TRUE), (?,FALSE), (?,TRUE), (?,TRUE)");
        try (var db = migrator()) {
            db.setReadOnly(true);
            db.setAutoCommit(false);
            assertEquals("on", scalar(db, "SHOW transaction_read_only"));
            String version = "SELECT storage_ref FROM tt.dataset_version WHERE id = ?";
            String original = scalar(db, version, dataset.original());
            String marked = scalar(db, version, dataset.protectedVersion());
            String issued = scalar(db, "SELECT storage_ref FROM tt.distribution_copy WHERE id = ?", copy);
            String orphan = UUID.randomUUID() + ".ttseg";
            String uncertain = UUID.randomUUID() + ".ttseg";
            String temp = ".import-" + UUID.randomUUID() + ".tmp";
            var expected = java.util.Map.of(original, "ORIGINAL", marked, "PROTECTED", issued, "COPY",
                    orphan, "ORPHELIN", uncertain, "A_CONSERVER", temp, "TEMPORAIRE", "unexpected.ttseg", "A_CONSERVER");
            for (String state : List.of("VALIDATED", "REVOKED")) {
                if (state.equals("REVOKED")) {
                    try (var writer = application()) {
                        recordRevocation(writer, dist, ownerA);
                        execute(writer, REVOKE, ownerA, dist);
                        writer.commit();
                    }
                }
                assertEquals(state, scalar(db, "SELECT state FROM tt.distribution WHERE id = ?", dist));
                try (var q = db.prepareStatement(sql)) {
                    bind(q, original, marked, issued, orphan, uncertain, temp, "unexpected.ttseg");
                    var results = new java.util.HashMap<String, String>();
                    try (var rows = q.executeQuery()) {
                        while (rows.next()) {
                            if (expected.containsKey(rows.getString(1))) {
                                assertNull(results.put(rows.getString(1), rows.getString(2)));
                            } else {
                                assertEquals("MANQUANT", rows.getString(2));
                            }
                        }
                    }
                    assertEquals(expected, results);
                }
                db.commit();
            }
            assertEquals("MANQUANT", scalar(db, "SELECT classement FROM (" +
                    query.strip().replace(";", "") + ") inventory WHERE nom = ?", issued));
            db.rollback();
        }
    }

    @Test
    void rowsOfAnotherOrganizationAreRefused() throws SQLException {
        var datasetA = protectedDataset(orgA, ownerA);
        var datasetB = protectedDataset(orgB, ownerB);
        try (var db = application()) {
            // Profil d'un compte de B déclaré dans A.
            expectSqlState(db, "42501", RECIPIENT, UUID.randomUUID(), orgA, destB, "x", managerA);
            // Distribution de A sur la version de B.
            expectSqlState(db, "23503", DISTRIBUTION, UUID.randomUUID(), orgA, datasetB.dataset(),
                    datasetB.protectedVersion(), managerA);
            // Destinataire de B prévu dans une distribution de A.
            UUID dist = distribution(db, orgA, datasetA, managerA);
            expectSqlState(db, "23503", PLAN, orgA, dist, profileB, 1);
            expectSqlState(db, "23503", PLAN, orgB, dist, profileB, 1);
            // Copie tirée d'une autre version que celle de la distribution.
            execute(db, PLAN, orgA, dist, profileA.get(1), 1);
            var valid = copyValues(orgA, dist, profileA.get(1), datasetA);
            expectSqlState(db, "23514", COPY, with(valid, 5, datasetA.original()));
            var otherDataset = protectedDataset(orgA, ownerA);
            expectSqlState(db, "23514", COPY, with(with(valid, 4, otherDataset.dataset()), 5, otherDataset.protectedVersion()));
            expectSqlState(db, "23503", COPY, with(valid, 1, orgB));
            assertDoesNotThrow(() -> execute(db, COPY, valid));
            db.rollback();
        }
    }

    @Test
    void theOriginalCanNeverBeDistributed() throws SQLException {
        var dataset = protectedDataset(orgA, ownerA);
        try (var db = application()) {
            expectSqlState(db, "23514", DISTRIBUTION, UUID.randomUUID(), orgA, dataset.dataset(), dataset.original(), managerA);
            expectSqlState(db, "23514", "INSERT INTO tt.distribution(id,organization_id,dataset_id,version_id,prepared_by,state)"
                    + " VALUES (?,?,?,?,?,'VALIDATED')", UUID.randomUUID(), orgA, dataset.dataset(), dataset.protectedVersion(), managerA);
            db.rollback();
        }
    }

    @Test
    void fourEyesAndRolesAreCheckedByTheDatabase() throws SQLException {
        var dataset = protectedDataset(orgA, ownerA);
        try (var db = application()) {
            // Préparation : GESTIONNAIRE actif uniquement.
            for (var preparer : List.of(ownerA, plainA, suspendedManagerA, managerB)) {
                expectSqlState(db, "42501", DISTRIBUTION, UUID.randomUUID(), orgA, dataset.dataset(),
                        dataset.protectedVersion(), preparer);
            }
            UUID dist = distribution(db, orgA, dataset, managerA);
            execute(db, PLAN, orgA, dist, profileA.get(2), 1);
            copy(db, orgA, dist, profileA.get(2), dataset);
            // Validation : PROPRIETAIRE actif, différent du préparateur.
            expectSqlState(db, "23514", VALIDATE, managerA, dist);
            expectSqlState(db, "42501", VALIDATE, plainA, dist);
            expectSqlState(db, "42501", VALIDATE, ownerB, dist);
            expectSqlState(db, "23514", "UPDATE tt.distribution SET state = 'VALIDATED' WHERE id = ?", dist);

            // Un compte qui a les deux rôles ne valide pas ce qu'il a préparé.
            UUID ownDist = distribution(db, orgA, dataset, dualA);
            execute(db, PLAN, orgA, ownDist, profileA.get(3), 1);
            copy(db, orgA, ownDist, profileA.get(3), dataset);
            expectSqlState(db, "23514", VALIDATE, dualA, ownDist);
            assertDoesNotThrow(() -> execute(db, VALIDATE, ownerA, ownDist));

            assertDoesNotThrow(() -> execute(db, VALIDATE, owner2A, dist));
            assertEquals(owner2A.toString(), scalar(db, "SELECT validated_by FROM tt.distribution WHERE id = ?", dist));
            db.rollback();
        }
        // Un propriétaire suspendu ne valide plus.
        UUID suspendedOwner = newUser(orgA, "ACTIVE", "PROPRIETAIRE");
        try (var db = migrator()) {
            execute(db, "UPDATE tt.app_user SET status = 'SUSPENDED' WHERE id = ?", suspendedOwner);
        }
        try (var db = application()) {
            UUID dist = distribution(db, orgA, dataset, managerA);
            execute(db, PLAN, orgA, dist, profileA.get(4), 1);
            copy(db, orgA, dist, profileA.get(4), dataset);
            expectSqlState(db, "42501", VALIDATE, suspendedOwner, dist);
            db.rollback();
        }
    }

    @Test
    void onlyTheThreeTransitionsAreAllowed() throws SQLException {
        var dataset = protectedDataset(orgA, ownerA);
        try (var db = application()) {
            UUID dist = distribution(db, orgA, dataset, managerA);
            expectSqlState(db, "23514", REVOKE, ownerA, dist);                              // PENDING -> REVOKED
            expectSqlState(db, "23514", "UPDATE tt.distribution SET state = 'PENDING' WHERE id = ?", dist);
            execute(db, PLAN, orgA, dist, profileA.get(5), 1);
            copy(db, orgA, dist, profileA.get(5), dataset);
            execute(db, VALIDATE, ownerA, dist);
            expectSqlState(db, "23514", "UPDATE tt.distribution SET state = 'PENDING', validated_by = NULL WHERE id = ?", dist);
            expectSqlState(db, "23514", CANCEL, "CANCELLED", managerA, dist);               // VALIDATED -> FAILED
            expectSqlState(db, "42501", REVOKE, managerA, dist);                            // révocation : propriétaire
            expectSqlState(db, "42501", REVOKE, null, dist);
            recordRevocation(db, dist, ownerA);
            execute(db, REVOKE, ownerA, dist);
            assertEquals("t", scalar(db, "SELECT ended_at IS NOT NULL FROM tt.distribution WHERE id = ?", dist));
            expectSqlState(db, "23514", "UPDATE tt.distribution SET state = 'VALIDATED' WHERE id = ?", dist);
            expectSqlState(db, "23514", REVOKE, ownerA, dist);                              // REVOKED est final

            // Annulation : PENDING -> FAILED, puis plus rien.
            UUID cancelled = distribution(db, orgA, dataset, managerA);
            expectSqlState(db, "23514", CANCEL, "CANCELLED", null, cancelled);              // annulation signée
            expectSqlState(db, "42501", CANCEL, "CANCELLED", plainA, cancelled);
            expectSqlState(db, "23514", CANCEL, "OOPS", managerA, cancelled);
            execute(db, CANCEL, "CANCELLED", managerA, cancelled);
            expectSqlState(db, "23514", VALIDATE, ownerA, cancelled);
            expectSqlState(db, "23514", CANCEL, "TIMEOUT", null, cancelled);
            // Un échec système n'a pas d'auteur.
            UUID crashed = distribution(db, orgA, dataset, managerA);
            assertDoesNotThrow(() -> execute(db, CANCEL, "GENERATION_FAILED", null, crashed));

            // tt_app ne pose ni horodatage ni autre colonne.
            expectSqlState(db, "42501", "UPDATE tt.distribution SET validated_at = now() WHERE id = ?", crashed);
            expectSqlState(db, "42501", "UPDATE tt.distribution SET version_id = version_id WHERE id = ?", crashed);
            db.rollback();
        }
        try (var db = migrator()) {
            db.setAutoCommit(false);
            UUID dist = UUID.randomUUID();
            execute(db, DISTRIBUTION, dist, orgA, dataset.dataset(), dataset.protectedVersion(), managerA);
            expectSqlState(db, "55000", "UPDATE tt.distribution SET prepared_by = ? WHERE id = ?", dualA, dist);
            db.rollback();
        }
    }

    @Test
    void validationNeedsExactlyOneCopyPerPlannedRecipient() throws SQLException {
        var dataset = protectedDataset(orgA, ownerA);
        try (var db = application()) {
            UUID empty = distribution(db, orgA, dataset, managerA);
            expectSqlState(db, "23514", VALIDATE, ownerA, empty);                           // aucun destinataire

            UUID dist = distribution(db, orgA, dataset, managerA);
            execute(db, PLAN, orgA, dist, profileA.get(6), 1);
            execute(db, PLAN, orgA, dist, profileA.get(7), 2);
            UUID first = copy(db, orgA, dist, profileA.get(6), dataset);
            expectSqlState(db, "23514", VALIDATE, ownerA, dist);                            // une copie manque
            expectSqlState(db, "23514", CANCEL, "GENERATION_FAILED", null, dist);           // des copies existent
            // Une copie par destinataire, jamais pour un destinataire non prévu.
            expectSqlState(db, "23505", COPY, copyValues(orgA, dist, profileA.get(6), dataset));
            expectSqlState(db, "23503", COPY, copyValues(orgA, dist, profileA.get(8), dataset));
            copy(db, orgA, dist, profileA.get(7), dataset);
            execute(db, VALIDATE, ownerA, dist);
            // Après validation : plus de destinataire ni de copie.
            expectSqlState(db, "23514", PLAN, orgA, dist, profileA.get(8), 1);
            expectSqlState(db, "23514", COPY, copyValues(orgA, dist, profileA.get(8), dataset));
            assertNotNull(first);

            // Une même personne peut recevoir une copie dans une autre distribution du même jeu.
            UUID again = distribution(db, orgA, dataset, managerA);
            execute(db, PLAN, orgA, again, profileA.get(6), 1);
            assertDoesNotThrow(() -> copy(db, orgA, again, profileA.get(6), dataset));
            db.rollback();
        }
    }

    @Test
    void recipientProfilesFollowTheirRules() throws SQLException {
        var dataset = protectedDataset(orgA, ownerA);
        UUID noRole = newUser(orgA, "ACTIVE");
        UUID suspended = newUser(orgA, "SUSPENDED", "DESTINATAIRE");
        UUID person = newUser(orgA, "ACTIVE", "DESTINATAIRE");
        try (var db = application()) {
            expectSqlState(db, "42501", RECIPIENT, UUID.randomUUID(), orgA, noRole, "x", managerA);
            expectSqlState(db, "42501", RECIPIENT, UUID.randomUUID(), orgA, suspended, "x", managerA);
            expectSqlState(db, "23503", RECIPIENT, UUID.randomUUID(), orgA, person, "x", managerB); // auteur hors organisation
            expectSqlState(db, "23514", "INSERT INTO tt.recipient(id,organization_id,user_id,purpose,valid_until,created_by)"
                    + " VALUES (?,?,?,'x',statement_timestamp() - interval '1 second',?)", UUID.randomUUID(), orgA, person, managerA);
            expectSqlState(db, "23514", "INSERT INTO tt.recipient(id,organization_id,user_id,purpose,valid_until,created_by,status)"
                    + " VALUES (?,?,?,'x',statement_timestamp() + interval '1 day',?,'REVOKED')", UUID.randomUUID(), orgA, person, managerA);
            expectSqlState(db, "23514", RECIPIENT, UUID.randomUUID(), orgA, person, "fin\u0007alité", managerA);
            expectSqlState(db, "23514", RECIPIENT, UUID.randomUUID(), orgA, person, "   ", managerA);

            UUID profile = recipient(db, orgA, person, managerA);
            expectSqlState(db, "23505", RECIPIENT, UUID.randomUUID(), orgA, person, "deuxième profil actif", managerA);
            // Validité : réduite, jamais prolongée ; finalité et compte immuables.
            execute(db, "UPDATE tt.recipient SET valid_until = valid_until - interval '1 day' WHERE id = ?", profile);
            expectSqlState(db, "23514", "UPDATE tt.recipient SET valid_until = valid_until + interval '1 second' WHERE id = ?", profile);
            expectSqlState(db, "42501", "UPDATE tt.recipient SET purpose = 'autre' WHERE id = ?", profile);
            expectSqlState(db, "42501", "DELETE FROM tt.recipient WHERE id = ?", profile);

            // Expiré : plus de préparation possible.
            UUID dist = distribution(db, orgA, dataset, managerA);
            execute(db, "UPDATE tt.recipient SET valid_until = created_at + interval '1 millisecond' WHERE id = ?", profile);
            expectSqlState(db, "23514", PLAN, orgA, dist, profile, 1);

            // Révoqué : définitif, mais un nouveau profil ACTIVE est possible pour le même compte.
            execute(db, "UPDATE tt.recipient SET status = 'REVOKED' WHERE id = ?", profile);
            expectSqlState(db, "23514", "UPDATE tt.recipient SET status = 'ACTIVE' WHERE id = ?", profile);
            expectSqlState(db, "23514", "UPDATE tt.recipient SET valid_until = valid_until - interval '1 second' WHERE id = ?", profile);
            expectSqlState(db, "23514", PLAN, orgA, dist, profile, 1);
            UUID renewed = recipient(db, orgA, person, managerA);
            execute(db, PLAN, orgA, dist, renewed, 1);
            db.commit();
        }
        try (var db = migrator()) {
            db.setAutoCommit(false);
            expectSqlState(db, "55000", "UPDATE tt.recipient SET purpose = 'autre' WHERE user_id = ? AND status = 'ACTIVE'", person);
            db.rollback();
        }
        // Compte suspendu après la préparation : aucune copie ne peut plus être produite (SR-AUZ-04).
        UUID late = newUser(orgA, "ACTIVE", "DESTINATAIRE");
        UUID dist;
        UUID lateProfile;
        try (var db = application()) {
            lateProfile = recipient(db, orgA, late, managerA);
            dist = distribution(db, orgA, dataset, managerA);
            execute(db, PLAN, orgA, dist, lateProfile, 1);
            db.commit();
        }
        try (var db = migrator()) {
            execute(db, "UPDATE tt.app_user SET status = 'SUSPENDED' WHERE id = ?", late);
        }
        try (var db = application()) {
            expectSqlState(db, "42501", COPY, copyValues(orgA, dist, lateProfile, dataset));
            db.rollback();
        }
    }

    @Test
    void atMostThirtyDistinctRecipientsPerDatasetOutsideFailedDistributions() throws SQLException {
        var dataset = protectedDataset(orgA, ownerA);
        var other = protectedDataset(orgA, ownerA);
        try (var db = application()) {
            UUID first = distribution(db, orgA, dataset, managerA);
            for (int i = 0; i < 20; i++) {
                execute(db, PLAN, orgA, first, profileA.get(i), 1);
            }
            UUID second = distribution(db, orgA, dataset, managerA);
            for (int i = 10; i < 30; i++) {                 // 10 en commun : 30 destinataires distincts
                execute(db, PLAN, orgA, second, profileA.get(i), 1);
            }
            expectSqlState(db, "23514", PLAN, orgA, second, profileA.get(30), 1);
            // Un autre jeu a sa propre limite.
            UUID elsewhere = distribution(db, orgA, other, managerA);
            assertDoesNotThrow(() -> execute(db, PLAN, orgA, elsewhere, profileA.get(30), 1));
            // Une distribution FAILED ne compte plus : 20 distincts restent, la place se libère.
            execute(db, CANCEL, "CANCELLED", managerA, first);
            assertDoesNotThrow(() -> execute(db, PLAN, orgA, second, profileA.get(30), 1));
            assertDoesNotThrow(() -> execute(db, PLAN, orgA, second, profileA.get(31), 1));
            db.rollback();
        }
    }

    @Test
    void historyIsAppendOnlyEvenForTheSchemaOwner() throws SQLException {
        var dataset = protectedDataset(orgA, ownerA);
        try (var db = application()) {
            UUID dist = distribution(db, orgA, dataset, managerA);
            execute(db, PLAN, orgA, dist, profileA.get(9), 1);
            copy(db, orgA, dist, profileA.get(9), dataset);
            execute(db, VALIDATE, ownerA, dist);
            db.commit();
        }
        try (var db = migrator()) {
            db.setAutoCommit(false);
            for (var sql : List.of(
                    "UPDATE tt.distribution_copy SET recipient_id = recipient_id", "DELETE FROM tt.distribution_copy",
                    "UPDATE tt.distribution_recipient SET quota = 10",
                    "DELETE FROM tt.distribution_recipient", "DELETE FROM tt.distribution", "DELETE FROM tt.recipient")) {
                expectSqlState(db, "55000", sql);
            }
            // Toutes ces tables sont référencées par une clé étrangère (distribution_copy l'est depuis V16, par
            // registry_entry et download_link) : un TRUNCATE simple est refusé par PostgreSQL (0A000) avant
            // notre déclencheur (55000). Les deux codes protègent ; les lignes doivent rester.
            for (var table : List.of("tt.distribution_copy", "tt.distribution_recipient", "tt.distribution", "tt.recipient")) {
                expectTruncateRefused(db, "TRUNCATE " + table, table);
            }
            // TRUNCATE ... CASCADE atteint les déclencheurs d'ajout seul.
            for (var table : List.of("tt.distribution_copy", "tt.distribution_recipient", "tt.distribution", "tt.recipient")) {
                expectTruncateRefused(db, "TRUNCATE " + table + " CASCADE", table);
            }
            db.rollback();
        }
    }

    @Test
    void theApplicationHasMinimalPrivileges() throws SQLException {
        try (var db = application()) {
            for (var table : List.of("recipient", "distribution", "distribution_recipient", "distribution_copy")) {
                String name = "tt." + table;
                for (var privilege : List.of("SELECT", "INSERT")) {
                    assertEquals("t", scalar(db, "SELECT has_table_privilege(current_user, ?, ?)", name, privilege),
                            name + " " + privilege);
                }
                for (var privilege : List.of("UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER")) {
                    assertEquals("f", scalar(db, "SELECT has_table_privilege(current_user, ?, ?)", name, privilege),
                            name + " " + privilege);
                }
                expectSqlState(db, "42501", "DELETE FROM " + name);
            }
            String column = "SELECT has_column_privilege(current_user, ?, ?, 'UPDATE')";
            for (var allowed : List.of("status", "valid_until")) {
                assertEquals("t", scalar(db, column, "tt.recipient", allowed), allowed);
            }
            for (var refused : List.of("purpose", "user_id", "organization_id", "created_at")) {
                assertEquals("f", scalar(db, column, "tt.recipient", refused), refused);
            }
            for (var allowed : List.of("state", "validated_by", "ended_by", "failure_code")) {
                assertEquals("t", scalar(db, column, "tt.distribution", allowed), allowed);
            }
            for (var refused : List.of("validated_at", "ended_at", "prepared_by", "prepared_at", "version_id")) {
                assertEquals("f", scalar(db, column, "tt.distribution", refused), refused);
            }
            for (var function : List.of("tt.distribution_actor_ok(uuid,uuid,text)", "tt.check_distribution_publishable(uuid)")) {
                assertEquals("f", scalar(db, "SELECT has_function_privilege(current_user, ?, 'EXECUTE')", function), function);
            }
            db.rollback();
        }
    }

    @Test
    void checksRejectInvalidValues() throws SQLException {
        var dataset = protectedDataset(orgA, ownerA);
        try (var db = application()) {
            UUID dist = distribution(db, orgA, dataset, managerA);
            expectSqlState(db, "23514", PLAN, orgA, dist, profileA.get(10), 0);
            expectSqlState(db, "23514", PLAN, orgA, dist, profileA.get(10), 11);
            execute(db, PLAN, orgA, dist, profileA.get(10), 10);
            var valid = copyValues(orgA, dist, profileA.get(10), dataset);
            for (var invalid : List.of(
                    with(valid, 8, "../../etc/passwd"), with(valid, 8, "a/" + UUID.randomUUID() + ".ttseg"),
                    with(valid, 8, UUID.randomUUID().toString().toUpperCase() + ".ttseg"),
                    with(valid, 7, new byte[31]), with(valid, 6, -1L), with(valid, 6, 1_000_001L),
                    with(valid, 9, 0), with(valid, 10, 0), with(valid, 11, 0), with(valid, 12, 0))) {
                expectSqlState(db, "23514", COPY, invalid);
            }
            assertDoesNotThrow(() -> execute(db, COPY, valid));
            db.rollback();
        }
    }
}
