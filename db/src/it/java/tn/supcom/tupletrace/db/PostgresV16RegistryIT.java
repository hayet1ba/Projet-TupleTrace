package tn.supcom.tupletrace.db;

import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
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

import java.io.ByteArrayOutputStream;
import java.math.BigDecimal;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Migration V16 (registre signé et chaîné, liens et journal des téléchargements), sur la base
 * PostgreSQL 17 jetable du profil postgres-it. S'exécute après PostgresV14DistributionIT (ordre
 * alphabétique imposé dans db/pom.xml) ; lancé seul, il applique lui-même les migrations.
 *
 * <p>Chaque test crée sa propre organisation : sa chaîne de registre commence donc à 1. Les signatures
 * sont factices (64 octets aléatoires) : la base vérifie la clé, pas la cryptographie, qui reste au service.
 */
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class PostgresV16RegistryIT {
    private final String url = required("TT_JDBC_URL");
    private final String migrationPassword = required("TT_MIGRATION_PASSWORD");
    private final String appPassword = required("TT_APP_PASSWORD");
    private final DatasetRepository datasets = new DatasetRepository();
    private final DatasetVersionRepository versions = new DatasetVersionRepository();
    private Flyway flyway;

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

    private static void expectSqlState(Connection connection, String state, String sql, Object... values)
            throws SQLException {
        var savepoint = connection.setSavepoint();
        var failure = assertThrows(SQLException.class, () -> execute(connection, sql, values), sql);
        connection.rollback(savepoint);
        assertEquals(state, failure.getSQLState(), sql + " " + Arrays.toString(values) + " : " + failure.getMessage());
    }

    private static byte[] randomBytes(int length) {
        var bytes = new byte[length];
        new SecureRandom().nextBytes(bytes);
        return bytes;
    }

    private static byte[] sha256(byte[] bytes) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(bytes);
    }

    // ------------------------------------------------------------------ une organisation complète

    /** Organisation de test : comptes, profils destinataires et clés de signature. */
    private record Org(UUID id, UUID owner, UUID owner2, UUID manager, UUID plain, UUID suspendedManager,
                       List<UUID> recipientUsers, List<UUID> profiles, UUID registryKey, UUID stagedKey, UUID sealKey) {}

    private static UUID user(Connection db, UUID organization, String status, String... roles) throws SQLException {
        UUID id = UUID.fromString(scalar(db, "INSERT INTO tt.app_user(organization_id,email,status) VALUES (?,?,?) RETURNING id",
                organization, "registry-" + UUID.randomUUID() + "@example.invalid", status));
        for (var role : roles) {
            execute(db, "INSERT INTO tt.role_assignment(organization_id,user_id,role_name) VALUES (?,?,?)",
                    organization, id, role);
        }
        return id;
    }

    private static UUID key(Connection db, UUID organization, String purpose, int version, String status)
            throws SQLException {
        return UUID.fromString(scalar(db, "INSERT INTO tt.signing_key_version(organization_id,purpose,version,store_alias,status)"
                + " VALUES (?,?,?,?,?) RETURNING key_id", organization, purpose, version, "k-" + UUID.randomUUID(), status));
    }

    private Org organization(int recipients) throws SQLException {
        UUID id;
        UUID owner;
        UUID owner2;
        UUID manager;
        UUID plain;
        UUID suspended;
        var users = new ArrayList<UUID>();
        UUID registryKey;
        UUID stagedKey;
        UUID sealKey;
        try (var db = migrator()) {
            db.setAutoCommit(false);
            id = UUID.fromString(scalar(db, "INSERT INTO tt.organization(name,status) VALUES (?, 'ACTIVE') RETURNING id",
                    "Registre " + UUID.randomUUID()));
            owner = user(db, id, "ACTIVE", "PROPRIETAIRE");
            owner2 = user(db, id, "ACTIVE", "PROPRIETAIRE");
            manager = user(db, id, "ACTIVE", "GESTIONNAIRE");
            plain = user(db, id, "ACTIVE");
            suspended = user(db, id, "SUSPENDED", "GESTIONNAIRE");
            for (int i = 0; i < recipients; i++) {
                users.add(user(db, id, "ACTIVE", "DESTINATAIRE"));
            }
            registryKey = key(db, id, "REGISTRY", 1, "ACTIVE");
            stagedKey = key(db, id, "REGISTRY", 2, "STAGED");
            sealKey = key(db, id, "SEAL", 1, "ACTIVE");
            db.commit();
        }
        var profiles = new ArrayList<UUID>();
        try (var db = application()) {
            for (var u : users) {
                UUID profile = UUID.randomUUID();
                execute(db, "INSERT INTO tt.recipient(id,organization_id,user_id,purpose,valid_until,created_by)"
                        + " VALUES (?,?,?,'Étude',statement_timestamp() + interval '30 days',?)", profile, id, u, manager);
                profiles.add(profile);
            }
            db.commit();
        }
        return new Org(id, owner, owner2, manager, plain, suspended, users, profiles, registryKey, stagedKey, sealKey);
    }

    /** Distribution PENDING d'une version PROTECTED, avec ses destinataires prévus et leurs copies (non inscrites). */
    private record Dist(UUID id, UUID dataset, UUID version, List<UUID> copies) {}

    private Dist pending(Connection db, Org org, int copies, int quota) throws SQLException {
        UUID dataset = UUID.randomUUID();
        datasets.insert(db, new NewDataset(dataset, org.id(), "registre-" + dataset + ".csv", org.owner()));
        datasets.insertSchema(db, org.id(), dataset, new DatasetSchemaDefinition(1, List.of(
                new DatasetAttribute(1, "id", DataType.INTEGER, null, null, AttributeRole.CLE, BigDecimal.ZERO, null),
                new DatasetAttribute(2, "t", DataType.DECIMAL, 5, 2, AttributeRole.ELIGIBLE,
                        new BigDecimal("0.05"), new BigDecimal("0.01")))));
        var original = new NewDatasetVersion(UUID.randomUUID(), org.id(), dataset, 1, 1, VersionKind.ORIGINAL, null, 10,
                Sha256Digest.of(randomBytes(32)), UUID.randomUUID(), 1, 1, org.owner());
        versions.insert(db, original);
        var protectedVersion = new NewDatasetVersion(UUID.randomUUID(), org.id(), dataset, 2, 1, VersionKind.PROTECTED,
                original.id(), 10, Sha256Digest.of(randomBytes(32)), UUID.randomUUID(), 1, 1, org.owner());
        versions.insert(db, protectedVersion);
        UUID dist = UUID.randomUUID();
        execute(db, "INSERT INTO tt.distribution(id,organization_id,dataset_id,version_id,prepared_by) VALUES (?,?,?,?,?)",
                dist, org.id(), dataset, protectedVersion.id(), org.manager());
        var copyIds = new ArrayList<UUID>();
        for (int i = 0; i < copies; i++) {
            UUID profile = org.profiles().get(i);
            execute(db, "INSERT INTO tt.distribution_recipient(organization_id,distribution_id,recipient_id,quota) VALUES (?,?,?,?)",
                    org.id(), dist, profile, quota);
            UUID copy = UUID.randomUUID();
            execute(db, "INSERT INTO tt.distribution_copy(id,organization_id,distribution_id,recipient_id,dataset_id,"
                    + "source_version_id,row_count,content_sha256,storage_ref,key_version,format_version,scheme_version,"
                    + "marking_key_version) VALUES (?,?,?,?,?,?,10,?,?,1,1,1,3)", copy, org.id(), dist, profile, dataset,
                    protectedVersion.id(), randomBytes(32), UUID.randomUUID() + ".ttseg");
            copyIds.add(copy);
        }
        return new Dist(dist, dataset, protectedVersion.id(), copyIds);
    }

    private static final String SIGN = "INSERT INTO tt.registry_signature(organization_id,sequence_no,key_id,signature)"
            + " VALUES (?,?,?,?)";
    private static final String VALIDATE = "UPDATE tt.distribution SET state = 'VALIDATED', validated_by = ? WHERE id = ?";
    private static final String REVOKE = "UPDATE tt.distribution SET state = 'REVOKED', ended_by = ? WHERE id = ?";
    private static final String LINK = "INSERT INTO tt.download_link(id,organization_id,distribution_id,copy_id,created_by,"
            + "token_sha256,max_uses,expires_at) VALUES (?,?,?,?,?,?,?,statement_timestamp() + ?::interval)";

    private static long appendCopy(Connection db, Org org, UUID copy, UUID actor) throws SQLException {
        return Long.parseLong(scalar(db, "SELECT sequence_no FROM tt.append_registry_copy(?,?,?)", org.id(), copy, actor));
    }

    private static void sign(Connection db, Org org, long entry) throws SQLException {
        execute(db, SIGN, org.id(), entry, org.registryKey(), randomBytes(64));
    }

    /** Distribution VALIDATED et validée en base (copies inscrites et signées), avec le quota donné. */
    private Dist validated(Org org, int copies, int quota) throws SQLException {
        try (var db = application()) {
            var dist = pending(db, org, copies, quota);
            for (var copy : dist.copies()) {
                sign(db, org, appendCopy(db, org, copy, org.manager()));
            }
            execute(db, VALIDATE, org.owner(), dist.id());
            db.commit();
            return dist;
        }
    }

    private static UUID link(Connection db, Org org, Dist dist, int copyIndex, UUID createdBy, byte[] tokenHash,
                             int maxUses, String lifetime) throws SQLException {
        UUID id = UUID.randomUUID();
        execute(db, LINK, id, org.id(), dist.id(), dist.copies().get(copyIndex), createdBy, tokenHash, maxUses, lifetime);
        return id;
    }

    private static String consume(Connection db, Org org, UUID actor, UUID copy, byte[] tokenHash) throws SQLException {
        return scalar(db, "SELECT tt.consume_download(?,?,?,?,?)", org.id(), actor, copy, tokenHash, UUID.randomUUID());
    }

    private static long downloads(Connection db, UUID copy) throws SQLException {
        return Long.parseLong(scalar(db, "SELECT count(*) FROM tt.copy_download WHERE copy_id = ?", copy));
    }

    @BeforeAll
    void migrate() {
        flyway = Flyway.configure().dataSource(url, "tt_migrator", migrationPassword)
                .defaultSchema("tt").createSchemas(false).cleanDisabled(true).load();
        flyway.migrate();
    }

    // ------------------------------------------------------------------ tests

    @Test
    void v16IsAppliedAfterV14() throws SQLException {
        var applied = Arrays.stream(flyway.info().applied())
                .filter(m -> m.getVersion() != null).map(m -> m.getVersion().getVersion()).toList();
        assertTrue(applied.contains("14") && applied.contains("16"), applied.toString());
        assertTrue(applied.indexOf("16") > applied.indexOf("14"));
        try (var db = migrator()) {
            for (var table : List.of("registry_entry", "registry_signature", "download_link", "copy_download")) {
                assertEquals("tt." + table, scalar(db, "SELECT to_regclass(?)::text", "tt." + table));
            }
        }
    }

    @Test
    void eachOrganizationHasAContinuousChainWhoseHashFollowsTheDocumentedFormat() throws Exception {
        var a = organization(3);
        var b = organization(1);
        validated(a, 3, 1);
        validated(b, 1, 1);
        try (var db = application()) {
            assertEquals("3", scalar(db, "SELECT max(sequence_no) FROM tt.registry_entry WHERE organization_id = ?", a.id()));
            assertEquals("1", scalar(db, "SELECT max(sequence_no) FROM tt.registry_entry WHERE organization_id = ?", b.id()));
            assertNull(scalar(db, "SELECT tt.registry_verify(?)", a.id()));
            assertNull(scalar(db, "SELECT tt.registry_verify(?)", b.id()));

            // Recalcul indépendant, en Java, du format documenté dans V16 (le service fera de même).
            byte[] previous = new byte[32];
            try (var query = db.prepareStatement("""
                    SELECT previous_hash, sequence_no, timestamptz_send(recorded_at), organization_id, distribution_id,
                           actor_id, copy_id, recipient_id, recipient_user_id, dataset_id, source_version_id,
                           content_sha256, marking_key_version, scheme_version, entry_type, entry_hash
                    FROM tt.registry_entry WHERE organization_id = ? ORDER BY sequence_no""")) {
                query.setObject(1, a.id());
                try (var rows = query.executeQuery()) {
                    while (rows.next()) {
                        assertArrayEquals(previous, rows.getBytes(1), "maillon");
                        var payload = new ByteArrayOutputStream();
                        payload.writeBytes("TupleTrace registry v1".getBytes(StandardCharsets.UTF_8));
                        payload.write(0);
                        payload.writeBytes(rows.getBytes(1));
                        payload.writeBytes(ByteBuffer.allocate(8).putLong(rows.getLong(2)).array());
                        payload.writeBytes(rows.getBytes(3));
                        for (int column = 4; column <= 6; column++) {
                            payload.writeBytes(uuid(rows.getObject(column, UUID.class)));
                        }
                        for (int column = 7; column <= 11; column++) {
                            payload.write(1);
                            payload.writeBytes(uuid(rows.getObject(column, UUID.class)));
                        }
                        payload.write(1);
                        payload.writeBytes(rows.getBytes(12));
                        payload.write(1);
                        payload.writeBytes(ByteBuffer.allocate(4).putInt(rows.getInt(13)).array());
                        payload.write(1);
                        payload.writeBytes(ByteBuffer.allocate(2).putShort(rows.getShort(14)).array());
                        payload.write(0); // pas de corrects_sequence_no
                        payload.writeBytes(rows.getString(15).getBytes(StandardCharsets.UTF_8));
                        payload.write(0); // pas de motif
                        assertArrayEquals(sha256(payload.toByteArray()), rows.getBytes(16), "entrée " + rows.getLong(2));
                        previous = rows.getBytes(16);
                    }
                }
            }
            db.rollback();
        }

        // Altérations faites en contournant le déclencheur (transaction annulée) : détectées.
        try (var db = migrator()) {
            db.setAutoCommit(false);
            execute(db, "ALTER TABLE tt.registry_entry DISABLE TRIGGER registry_entry_append_only");
            execute(db, "UPDATE tt.registry_entry SET previous_hash = ? WHERE organization_id = ? AND sequence_no = 2",
                    randomBytes(32), a.id());
            assertEquals("2", scalar(db, "SELECT tt.registry_verify(?)", a.id()));
            db.rollback();
        }
        try (var db = migrator()) {
            db.setAutoCommit(false);
            execute(db, "ALTER TABLE tt.distribution_copy DISABLE TRIGGER distribution_copy_append_only");
            execute(db, "UPDATE tt.distribution_copy SET content_sha256 = ? WHERE id = (SELECT copy_id FROM tt.registry_entry"
                    + " WHERE organization_id = ? AND sequence_no = 3)", randomBytes(32), a.id());
            assertEquals("3", scalar(db, "SELECT tt.registry_verify(?)", a.id()), "relation copie–hash modifiée en base");
            db.rollback();
        }
        try (var db = application()) {
            assertNull(scalar(db, "SELECT tt.registry_verify(?)", a.id()), "rien n'a été modifié");
            db.rollback();
        }
    }

    private static byte[] uuid(UUID id) {
        return ByteBuffer.allocate(16).putLong(id.getMostSignificantBits()).putLong(id.getLeastSignificantBits()).array();
    }

    @Test
    void onlyAnActiveManagerOrOwnerRegistersACopyOnceWhileThePendingDistributionLasts() throws SQLException {
        var org = organization(2);
        var other = organization(1);
        try (var db = application()) {
            var dist = pending(db, org, 2, 1);
            UUID copy = dist.copies().getFirst();
            String append = "SELECT * FROM tt.append_registry_copy(?,?,?)";
            for (var actor : List.of(org.plain(), org.recipientUsers().getFirst(), org.suspendedManager(), other.owner())) {
                expectSqlState(db, "42501", append, org.id(), copy, actor);
            }
            expectSqlState(db, "23503", append, other.id(), copy, other.manager());       // copie d'une autre organisation
            assertEquals(1L, appendCopy(db, org, copy, org.manager()));
            expectSqlState(db, "23505", append, org.id(), copy, org.owner());             // une seule inscription par copie
            assertEquals(2L, appendCopy(db, org, dist.copies().get(1), org.owner()));
            sign(db, org, 1);
            sign(db, org, 2);
            execute(db, VALIDATE, org.owner2(), dist.id());
            db.commit();
        }
        try (var db = application()) {
            // La distribution n'est plus PENDING : plus d'inscription.
            var copy = scalar(db, "SELECT copy_id FROM tt.registry_entry WHERE organization_id = ? AND sequence_no = 1", org.id());
            expectSqlState(db, "23514", "SELECT * FROM tt.append_registry_copy(?,?,?)", org.id(), UUID.fromString(copy), org.manager());
            db.rollback();
        }
    }

    @Test
    void signaturesNeedTheActiveRegistryKeyOfTheOrganization() throws SQLException {
        var org = organization(1);
        var other = organization(1);
        try (var db = application()) {
            var dist = pending(db, org, 1, 1);
            long entry = appendCopy(db, org, dist.copies().getFirst(), org.manager());
            for (var wrongKey : List.of(org.stagedKey(), org.sealKey(), other.registryKey())) {
                expectSqlState(db, "23514", SIGN, org.id(), entry, wrongKey, randomBytes(64));
            }
            expectSqlState(db, "23514", SIGN, org.id(), entry, org.registryKey(), randomBytes(63));
            expectSqlState(db, "23514", SIGN, org.id(), entry, org.registryKey(), randomBytes(65));
            expectSqlState(db, "23503", SIGN, org.id(), entry + 100, org.registryKey(), randomBytes(64));
            sign(db, org, entry);
            expectSqlState(db, "23505", SIGN, org.id(), entry, org.registryKey(), randomBytes(64));
            db.rollback();
        }
    }

    @Test
    void validationNeedsASignedRegistryEntryForEveryCopy() throws SQLException {
        var org = organization(2);
        try (var db = application()) {
            var dist = pending(db, org, 2, 1);
            expectSqlState(db, "23514", VALIDATE, org.owner(), dist.id());               // aucune entrée
            long first = appendCopy(db, org, dist.copies().get(0), org.manager());
            sign(db, org, first);
            expectSqlState(db, "23514", VALIDATE, org.owner(), dist.id());               // une copie non inscrite
            long second = appendCopy(db, org, dist.copies().get(1), org.manager());
            expectSqlState(db, "23514", VALIDATE, org.owner(), dist.id());               // une entrée non signée
            sign(db, org, second);
            assertDoesNotThrow(() -> execute(db, VALIDATE, org.owner(), dist.id()));
            db.rollback();
        }
    }

    @Test
    void revocationNeedsASignedRevocationEntryWrittenByAnOwner() throws SQLException {
        var org = organization(1);
        var dist = validated(org, 1, 1);
        String record = "SELECT * FROM tt.append_registry_revocation(?,?,?)";
        try (var db = application()) {
            expectSqlState(db, "23514", REVOKE, org.owner(), dist.id());                 // aucune entrée
            for (var actor : List.of(org.manager(), org.plain(), org.recipientUsers().getFirst())) {
                expectSqlState(db, "42501", record, org.id(), dist.id(), actor);
            }
            long entry = Long.parseLong(scalar(db, "SELECT sequence_no FROM tt.append_registry_revocation(?,?,?)",
                    org.id(), dist.id(), org.owner()));
            expectSqlState(db, "23514", REVOKE, org.owner(), dist.id());                 // entrée non signée
            sign(db, org, entry);
            execute(db, REVOKE, org.owner2(), dist.id());
            expectSqlState(db, "23514", record, org.id(), dist.id(), org.owner());       // plus VALIDATED
            db.commit();
        }
        try (var db = application()) {
            var pendingDist = pending(db, org, 0, 1);
            expectSqlState(db, "23514", record, org.id(), pendingDist.id(), org.owner()); // jamais validée
            var other = organization(0);
            expectSqlState(db, "23503", record, other.id(), dist.id(), other.owner());     // distribution d'une autre organisation
            expectSqlState(db, "42501", record, other.id(), dist.id(), org.owner());       // acteur d'une autre organisation
            db.rollback();
        }
    }

    @Test
    void correctionsAreCompensatingEntriesWrittenByAnOwner() throws SQLException {
        var org = organization(1);
        var other = organization(1);
        validated(org, 1, 1);
        validated(other, 1, 1);
        String correct = "SELECT * FROM tt.append_registry_correction(?,?,?,?)";
        try (var db = application()) {
            expectSqlState(db, "42501", correct, org.id(), 1L, org.manager(), "ADMINISTRATIVE");
            expectSqlState(db, "23514", correct, org.id(), 1L, org.owner(), "OOPS");
            expectSqlState(db, "23503", correct, org.id(), 99L, org.owner(), "ERRONEOUS_HASH");
            expectSqlState(db, "42501", correct, org.id(), 1L, other.owner(), "ERRONEOUS_HASH");
            long entry = Long.parseLong(scalar(db, "SELECT sequence_no FROM tt.append_registry_correction(?,?,?,?)",
                    org.id(), 1L, org.owner(), "ERRONEOUS_RECIPIENT"));
            assertEquals(2L, entry);
            assertEquals("1", scalar(db, "SELECT corrects_sequence_no FROM tt.registry_entry WHERE organization_id = ? AND sequence_no = 2", org.id()));
            assertEquals("COPY_ISSUED", scalar(db, "SELECT entry_type FROM tt.registry_entry WHERE organization_id = ? AND sequence_no = 1", org.id()),
                    "l'entrée corrigée reste en place");
            assertNull(scalar(db, "SELECT tt.registry_verify(?)", org.id()));
            db.rollback();
        }
    }

    @Test
    void linksAreCreatedByTheRecipientWithinQuotaAndForAtMost24Hours() throws Exception {
        var org = organization(2);
        var dist = validated(org, 2, 3);
        UUID recipient = org.recipientUsers().get(0);
        try (var db = application()) {
            expectSqlState(db, "42501", LINK, UUID.randomUUID(), org.id(), dist.id(), dist.copies().get(0),
                    org.recipientUsers().get(1), randomBytes(32), 1, "1 hour");               // pas son destinataire
            expectSqlState(db, "42501", LINK, UUID.randomUUID(), org.id(), dist.id(), dist.copies().get(0),
                    org.owner(), randomBytes(32), 1, "1 hour");
            expectSqlState(db, "23514", LINK, UUID.randomUUID(), org.id(), dist.id(), dist.copies().get(0),
                    recipient, randomBytes(32), 1, "24 hours 1 second");
            expectSqlState(db, "23514", LINK, UUID.randomUUID(), org.id(), dist.id(), dist.copies().get(0),
                    recipient, randomBytes(32), 1, "-1 second");
            expectSqlState(db, "23514", LINK, UUID.randomUUID(), org.id(), dist.id(), dist.copies().get(0),
                    recipient, randomBytes(32), 4, "1 hour");                                 // au-delà du quota
            expectSqlState(db, "23514", LINK, UUID.randomUUID(), org.id(), dist.id(), dist.copies().get(0),
                    recipient, new byte[31], 1, "1 hour");
            byte[] token = randomBytes(32);
            link(db, org, dist, 0, recipient, token, 2, "3 seconds");
            expectSqlState(db, "23505", LINK, UUID.randomUUID(), org.id(), dist.id(), dist.copies().get(0),
                    recipient, token, 1, "1 hour");
            assertNotNull(consume(db, org, recipient, dist.copies().get(0), token));
            link(db, org, dist, 0, recipient, randomBytes(32), 1, "24 hours");              // 2 + 1 = 3
            expectSqlState(db, "23514", LINK, UUID.randomUUID(), org.id(), dist.id(), dist.copies().get(0),
                    recipient, randomBytes(32), 1, "1 hour");
            db.commit();
        }
        Thread.sleep(3_500); // le premier lien expire : seul son téléchargement réel reste compté
        try (var db = application()) {
            assertDoesNotThrow(() -> link(db, org, dist, 0, recipient, randomBytes(32), 1, "1 hour")); // 1 + 1 + 1
            expectSqlState(db, "23514", LINK, UUID.randomUUID(), org.id(), dist.id(), dist.copies().get(0),
                    recipient, randomBytes(32), 1, "1 hour");
            db.rollback();
        }
        // Pas de lien pour une distribution PENDING, ni pour un destinataire révoqué.
        try (var db = application()) {
            var pendingDist = pending(db, org, 1, 1);
            expectSqlState(db, "23514", LINK, UUID.randomUUID(), org.id(), pendingDist.id(), pendingDist.copies().get(0),
                    recipient, randomBytes(32), 1, "1 hour");
            execute(db, "UPDATE tt.recipient SET status = 'REVOKED' WHERE id = ?", org.profiles().get(1));
            expectSqlState(db, "23514", LINK, UUID.randomUUID(), org.id(), dist.id(), dist.copies().get(1),
                    org.recipientUsers().get(1), randomBytes(32), 1, "1 hour");
            db.rollback();
        }
    }

    @Test
    void aDownloadIsAuthorizedThenConsumedByCountingNeverByACounter() throws Exception {
        var org = organization(2);
        var dist = validated(org, 2, 2);
        UUID recipient = org.recipientUsers().get(0);
        UUID copy = dist.copies().get(0);
        byte[] token = randomBytes(32);
        try (var db = application()) {
            link(db, org, dist, 0, recipient, token, 2, "1 hour");
            db.commit();
        }
        try (var db = application()) {
            // Refus uniformes (NULL), sans rien consommer.
            assertNull(consume(db, org, recipient, copy, randomBytes(32)), "mauvais jeton");
            assertNull(consume(db, org, recipient, copy, new byte[31]), "jeton mal formé");
            assertNull(consume(db, org, org.recipientUsers().get(1), copy, token), "autre destinataire");
            assertNull(consume(db, org, org.owner(), copy, token), "propriétaire");
            assertNull(consume(db, org, recipient, dist.copies().get(1), token), "jeton d'une autre copie");
            assertNull(scalar(db, "SELECT tt.consume_download(?,?,?,?,?)", UUID.randomUUID(), recipient, copy, token,
                    UUID.randomUUID()), "autre organisation");
            assertEquals(0, downloads(db, copy), "aucune tentative refusée n'a consommé le lien");
            // Deux usages, puis plus rien.
            assertNotNull(consume(db, org, recipient, copy, token));
            assertNotNull(consume(db, org, recipient, copy, token));
            assertNull(consume(db, org, recipient, copy, token));
            assertEquals(2, downloads(db, copy));
            assertEquals(recipient.toString(), scalar(db, "SELECT DISTINCT user_id FROM tt.copy_download WHERE copy_id = ?", copy));
            db.commit();
        }
        // Lien expiré.
        UUID second = org.recipientUsers().get(1);
        byte[] shortToken = randomBytes(32);
        try (var db = application()) {
            link(db, org, dist, 1, second, shortToken, 1, "1 second");
            db.commit();
        }
        Thread.sleep(1_500);
        try (var db = application()) {
            assertNull(consume(db, org, second, dist.copies().get(1), shortToken), "lien expiré");
            db.rollback();
        }
    }

    @Test
    void revocationsAndSuspensionsBlockNewDownloadsImmediately() throws Exception {
        var org = organization(3);
        var dist = validated(org, 3, 3);
        var tokens = new ArrayList<byte[]>();
        try (var db = application()) {
            for (int i = 0; i < 3; i++) {
                byte[] token = randomBytes(32);
                link(db, org, dist, i, org.recipientUsers().get(i), token, 3, "1 hour");
                tokens.add(token);
            }
            db.commit();
        }
        try (var db = application()) {
            execute(db, "UPDATE tt.recipient SET status = 'REVOKED' WHERE id = ?", org.profiles().get(0));
            assertNull(consume(db, org, org.recipientUsers().get(0), dist.copies().get(0), tokens.get(0)), "destinataire révoqué");
            db.commit();
        }
        try (var db = migrator()) {
            execute(db, "UPDATE tt.app_user SET status = 'SUSPENDED' WHERE id = ?", org.recipientUsers().get(1));
        }
        try (var db = application()) {
            assertNull(consume(db, org, org.recipientUsers().get(1), dist.copies().get(1), tokens.get(1)), "compte suspendu");
            assertNotNull(consume(db, org, org.recipientUsers().get(2), dist.copies().get(2), tokens.get(2)));
            long entry = Long.parseLong(scalar(db, "SELECT sequence_no FROM tt.append_registry_revocation(?,?,?)",
                    org.id(), dist.id(), org.owner()));
            sign(db, org, entry);
            execute(db, REVOKE, org.owner(), dist.id());
            assertNull(consume(db, org, org.recipientUsers().get(2), dist.copies().get(2), tokens.get(2)), "distribution révoquée");
            db.commit();
        }
    }

    @Test
    void aSingleUseLinkServesOnlyOneOfTwoConcurrentDownloads() throws Exception {
        var org = organization(1);
        var dist = validated(org, 1, 1);
        UUID recipient = org.recipientUsers().getFirst();
        byte[] token = randomBytes(32);
        try (var db = application()) {
            link(db, org, dist, 0, recipient, token, 1, "1 hour");
            db.commit();
        }
        var start = new CountDownLatch(1);
        var pool = Executors.newFixedThreadPool(2);
        try {
            var results = new ArrayList<Future<String>>();
            for (int i = 0; i < 2; i++) {
                results.add(pool.submit(() -> {
                    try (var db = application()) {
                        start.await();
                        String id = consume(db, org, recipient, dist.copies().getFirst(), token);
                        Thread.sleep(200); // garde le verrou un moment : l'autre transaction attend
                        db.commit();
                        return id;
                    }
                }));
            }
            start.countDown();
            int served = 0;
            for (var result : results) {
                served += result.get() == null ? 0 : 1;
            }
            assertEquals(1, served);
        } finally {
            pool.shutdownNow();
        }
        try (var db = application()) {
            assertEquals(1, downloads(db, dist.copies().getFirst()));
            db.rollback();
        }
    }

    @Test
    void registryAndJournalsAreAppendOnlyEvenForTheSchemaOwner() throws SQLException {
        var org = organization(1);
        var dist = validated(org, 1, 1);
        try (var db = application()) {
            byte[] token = randomBytes(32);
            link(db, org, dist, 0, org.recipientUsers().getFirst(), token, 1, "1 hour");
            assertNotNull(consume(db, org, org.recipientUsers().getFirst(), dist.copies().getFirst(), token));
            db.commit();
        }
        try (var db = migrator()) {
            db.setAutoCommit(false);
            for (var sql : List.of(
                    "UPDATE tt.registry_entry SET actor_id = actor_id", "DELETE FROM tt.registry_entry",
                    "TRUNCATE tt.registry_signature", "UPDATE tt.registry_signature SET signature = signature",
                    "DELETE FROM tt.registry_signature", "UPDATE tt.download_link SET max_uses = 10",
                    "DELETE FROM tt.download_link", "UPDATE tt.copy_download SET user_id = user_id",
                    "DELETE FROM tt.copy_download", "TRUNCATE tt.copy_download")) {
                expectSqlState(db, "55000", sql);
            }
            db.rollback();
        }
    }

    @Test
    void theApplicationWritesTheRegistryAndTheJournalOnlyThroughTheFunctions() throws SQLException {
        try (var db = application()) {
            String table = "SELECT has_table_privilege(current_user, ?, ?)";
            for (var name : List.of("tt.registry_entry", "tt.copy_download")) {
                assertEquals("t", scalar(db, table, name, "SELECT"), name);
                for (var privilege : List.of("INSERT", "UPDATE", "DELETE", "TRUNCATE")) {
                    assertEquals("f", scalar(db, table, name, privilege), name + " " + privilege);
                }
            }
            for (var name : List.of("tt.registry_signature", "tt.download_link")) {
                assertEquals("t", scalar(db, table, name, "SELECT"), name);
                assertEquals("t", scalar(db, table, name, "INSERT"), name);
                for (var privilege : List.of("UPDATE", "DELETE", "TRUNCATE")) {
                    assertEquals("f", scalar(db, table, name, privilege), name + " " + privilege);
                }
            }
            String function = "SELECT has_function_privilege(current_user, ?, 'EXECUTE')";
            for (var allowed : List.of("tt.append_registry_copy(uuid,uuid,uuid)", "tt.append_registry_revocation(uuid,uuid,uuid)",
                    "tt.append_registry_correction(uuid,bigint,uuid,text)", "tt.registry_verify(uuid)",
                    "tt.consume_download(uuid,uuid,uuid,bytea,uuid)")) {
                assertEquals("t", scalar(db, function, allowed), allowed);
            }
            for (var refused : List.of("tt.registry_append(tt.registry_entry)", "tt.registry_entry_payload(tt.registry_entry)",
                    "tt.registry_copy_matches(tt.registry_entry)", "tt.download_reserved_uses(uuid)")) {
                assertEquals("f", scalar(db, function, refused), refused);
            }
            expectSqlState(db, "42501", "INSERT INTO tt.copy_download(organization_id,copy_id,link_id,user_id,correlation_id)"
                    + " VALUES (?,?,?,?,?)", UUID.randomUUID(), UUID.randomUUID(), UUID.randomUUID(), UUID.randomUUID(), UUID.randomUUID());
            // Lecteur d'audit : lecture du registre et vérification de la chaîne.
            for (var name : List.of("tt.registry_entry", "tt.registry_signature")) {
                assertEquals("t", scalar(db, "SELECT has_table_privilege('tt_audit_reader', ?, 'SELECT')", name), name);
            }
            assertEquals("t", scalar(db, "SELECT has_function_privilege('tt_audit_reader', 'tt.registry_verify(uuid)', 'EXECUTE')"));
            db.rollback();
        }
    }
}
