package tn.supcom.tupletrace.api.distribution;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.junit.jupiter.api.io.TempDir;
import tn.supcom.tupletrace.api.dataset.BusinessTransactions;
import tn.supcom.tupletrace.api.dataset.DatasetKeys;
import tn.supcom.tupletrace.api.dataset.SegmentedAeadStore;
import tn.supcom.tupletrace.api.distribution.DistributionException.Reason;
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
import tn.supcom.tupletrace.security.AccessTokens;

import javax.crypto.KeyGenerator;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Liens et téléchargements sur la base PostgreSQL 17 jetable du profil postgres-it : services réels,
 * dépôts réels, AuditTrail réel, fonctions et déclencheurs V16, compte tt_app, vraie copie chiffrée
 * (SegmentedAeadStore). La distribution VALIDATED est fabriquée par SQL, comme dans PostgresV16RegistryIT :
 * copies, entrées du registre signées (signature factice de 64 octets : la base ne vérifie pas la
 * cryptographie), puis passage à VALIDATED.
 */
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class CopyDownloadIT {
    private static final char[] PASSWORD = "mot-de-passe-de-test-uniquement".toCharArray();
    private static final String JSON = "application/json";
    private static final byte[] CSV = "id,t\n1,21.38\n2,19.01\n3,-4.50\n".getBytes(StandardCharsets.UTF_8);

    @TempDir static Path keyDir;
    @TempDir static Path dataDir;

    private final String url = required("TT_JDBC_URL");
    private final String migrationPassword = required("TT_MIGRATION_PASSWORD");
    private final String appPassword = required("TT_APP_PASSWORD");
    private final DatasetRepository datasets = new DatasetRepository();
    private final DatasetVersionRepository versions = new DatasetVersionRepository();
    private SegmentedAeadStore store;
    private CopyService copies;

    private UUID org;
    private UUID owner;
    private UUID manager;
    private UUID registryKey;
    private UUID dest1;
    private UUID dest2;
    private UUID profile1;
    private UUID profile2;
    private UUID otherOrg;
    private UUID otherDest;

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

    /** Équivalent JDBC de JtaBusinessTransactions. */
    private final BusinessTransactions transactions = new BusinessTransactions() {
        @Override
        public <T> T run(Work<T> work) throws Exception {
            try (var connection = application()) {
                try {
                    T result = work.run(connection);
                    connection.commit();
                    return result;
                } finally {
                    connection.rollback(); // sans effet après un commit réussi
                }
            }
        }
    };

    private static String scalar(Connection db, String sql, Object... values) throws SQLException {
        try (var query = db.prepareStatement(sql)) {
            for (int i = 0; i < values.length; i++) {
                query.setObject(i + 1, values[i]);
            }
            try (var rows = query.executeQuery()) {
                assertTrue(rows.next(), sql);
                return rows.getString(1);
            }
        }
    }

    private static void execute(Connection db, String sql, Object... values) throws SQLException {
        try (var statement = db.prepareStatement(sql)) {
            for (int i = 0; i < values.length; i++) {
                statement.setObject(i + 1, values[i]);
            }
            statement.execute();
        }
    }

    private static UUID user(Connection db, UUID organization, String... roles) throws SQLException {
        UUID id = UUID.fromString(scalar(db, "INSERT INTO tt.app_user(organization_id,email,status) VALUES (?,?,'ACTIVE') RETURNING id",
                organization, "copies-" + UUID.randomUUID() + "@example.invalid"));
        for (var role : roles) {
            execute(db, "INSERT INTO tt.role_assignment(organization_id,user_id,role_name) VALUES (?,?,?)", organization, id, role);
        }
        return id;
    }

    private static UUID profile(Connection db, UUID organization, UUID account, UUID createdBy) throws SQLException {
        UUID id = UUID.randomUUID();
        execute(db, "INSERT INTO tt.recipient(id,organization_id,user_id,purpose,valid_until,created_by)"
                + " VALUES (?,?,?,'Étude',statement_timestamp() + interval '30 days',?)", id, organization, account, createdBy);
        return id;
    }

    private static void writeKeyStore(Path directory) throws Exception {
        var keyStore = KeyStore.getInstance("PKCS12");
        keyStore.load(null, PASSWORD);
        var generator = KeyGenerator.getInstance("AES");
        generator.init(256);
        keyStore.setEntry("tt-datasets-v1", new KeyStore.SecretKeyEntry(generator.generateKey()),
                new KeyStore.PasswordProtection(PASSWORD));
        try (var out = Files.newOutputStream(directory.resolve(DatasetKeys.FILE_NAME))) {
            keyStore.store(out, PASSWORD);
        }
    }

    @BeforeAll
    void prepare() throws Exception {
        writeKeyStore(keyDir);
        store = new SegmentedAeadStore(dataDir, new DatasetKeys(keyDir, PASSWORD::clone));
        copies = new CopyService(CopyStore.jdbc(), () -> CopyContents.of(store));
        try (var db = migrator()) {
            db.setAutoCommit(false);
            org = UUID.fromString(scalar(db, "INSERT INTO tt.organization(name,status) VALUES (?, 'ACTIVE') RETURNING id",
                    "Copies " + UUID.randomUUID()));
            owner = user(db, org, "PROPRIETAIRE");
            manager = user(db, org, "GESTIONNAIRE");
            dest1 = user(db, org, "DESTINATAIRE");
            dest2 = user(db, org, "DESTINATAIRE");
            registryKey = UUID.fromString(scalar(db, "INSERT INTO tt.signing_key_version(organization_id,purpose,version,"
                    + "store_alias,status) VALUES (?,'REGISTRY',1,?,'ACTIVE') RETURNING key_id", org, "k-" + UUID.randomUUID()));
            otherOrg = UUID.fromString(scalar(db, "INSERT INTO tt.organization(name,status) VALUES (?, 'ACTIVE') RETURNING id",
                    "Copies B " + UUID.randomUUID()));
            otherDest = user(db, otherOrg, "DESTINATAIRE");
            db.commit();
        }
        try (var db = application()) {
            profile1 = profile(db, org, dest1, manager);
            profile2 = profile(db, org, dest2, manager);
            db.commit();
        }
    }

    private record Fixture(UUID distribution, UUID copy1, UUID copy2) {}

    /** Distribution VALIDATED d'un nouveau jeu : une copie chiffrée par destinataire, au quota donné. */
    private Fixture validated(int quota, boolean alteredHash) throws Exception {
        try (var db = application()) {
            UUID dataset = UUID.randomUUID();
            datasets.insert(db, new NewDataset(dataset, org, "mesures-" + dataset + ".csv", owner));
            datasets.insertSchema(db, org, dataset, new DatasetSchemaDefinition(1, List.of(
                    new DatasetAttribute(1, "id", DataType.INTEGER, null, null, AttributeRole.CLE, BigDecimal.ZERO, null),
                    new DatasetAttribute(2, "t", DataType.DECIMAL, 5, 2, AttributeRole.ELIGIBLE,
                            new BigDecimal("0.05"), new BigDecimal("0.01")))));
            var original = new NewDatasetVersion(UUID.randomUUID(), org, dataset, 1, 1, VersionKind.ORIGINAL, null, 3,
                    Sha256Digest.of(random(32)), UUID.randomUUID(), 1, 1, owner);
            versions.insert(db, original);
            var protectedVersion = new NewDatasetVersion(UUID.randomUUID(), org, dataset, 2, 1, VersionKind.PROTECTED,
                    original.id(), 3, Sha256Digest.of(random(32)), UUID.randomUUID(), 1, 1, owner);
            versions.insert(db, protectedVersion);
            UUID dist = UUID.randomUUID();
            execute(db, "INSERT INTO tt.distribution(id,organization_id,dataset_id,version_id,prepared_by) VALUES (?,?,?,?,?)",
                    dist, org, dataset, protectedVersion.id(), manager);
            var ids = new ArrayList<UUID>();
            for (var profile : List.of(profile1, profile2)) {
                execute(db, "INSERT INTO tt.distribution_recipient(organization_id,distribution_id,recipient_id,quota)"
                        + " VALUES (?,?,?,?)", org, dist, profile, quota);
                UUID copy = UUID.randomUUID();
                String storageRef = UUID.randomUUID() + ".ttseg";
                int keyVersion;
                try (var out = Files.newOutputStream(dataDir.resolve(storageRef))) {
                    var encrypted = store.encrypt(out, new SegmentedAeadStore.ObjectId(org, dataset, copy));
                    encrypted.write(CSV);
                    encrypted.finish();
                    keyVersion = encrypted.keyVersion();
                }
                byte[] sha = alteredHash ? random(32) : MessageDigest.getInstance("SHA-256").digest(CSV);
                execute(db, "INSERT INTO tt.distribution_copy(id,organization_id,distribution_id,recipient_id,dataset_id,"
                        + "source_version_id,row_count,content_sha256,storage_ref,key_version,format_version,scheme_version,"
                        + "marking_key_version) VALUES (?,?,?,?,?,?,3,?,?,?,1,1,1)", copy, org, dist, profile, dataset,
                        protectedVersion.id(), sha, storageRef, keyVersion);
                long entry = Long.parseLong(scalar(db, "SELECT sequence_no FROM tt.append_registry_copy(?,?,?)",
                        org, copy, manager));
                execute(db, "INSERT INTO tt.registry_signature(organization_id,sequence_no,key_id,signature) VALUES (?,?,?,?)",
                        org, entry, registryKey, random(64));
                ids.add(copy);
            }
            execute(db, "UPDATE tt.distribution SET state = 'VALIDATED', validated_by = ? WHERE id = ?", owner, dist);
            db.commit();
            return new Fixture(dist, ids.get(0), ids.get(1));
        }
    }

    private static byte[] random(int length) {
        var bytes = new byte[length];
        new SecureRandom().nextBytes(bytes);
        return bytes;
    }

    private static AccessTokens.Identity as(UUID account, UUID organization) {
        return new AccessTokens.Identity(account, UUID.randomUUID(), Instant.now().plusSeconds(600), organization, null,
                "copies:download");
    }

    private static InputStream body(int maxUses, int ttlMinutes) {
        return new ByteArrayInputStream(("{\"maxUses\":" + maxUses + ",\"ttlMinutes\":" + ttlMinutes + "}")
                .getBytes(StandardCharsets.UTF_8));
    }

    private String link(UUID account, UUID copy, int maxUses) {
        return copies.createLink(transactions, as(account, org), UUID.randomUUID(), copy, JSON, body(maxUses, 30)).token();
    }

    private byte[] download(UUID account, UUID organization, UUID copy, String token, UUID correlation) throws Exception {
        var delivery = copies.download(transactions, as(account, organization), correlation, Optional.of(copy), token);
        var out = new ByteArrayOutputStream();
        delivery.writeTo(out);
        return out.toByteArray();
    }

    private long downloads(UUID copy) throws SQLException {
        try (var db = migrator()) {
            return Long.parseLong(scalar(db, "SELECT count(*) FROM tt.copy_download WHERE copy_id = ?", copy));
        }
    }

    /** Événements d'audit d'une requête : « TYPE acteur cible ». */
    private List<String> auditOf(UUID correlation) throws SQLException {
        try (var db = migrator(); var query = db.prepareStatement(
                "SELECT event_type, actor_id, target_id FROM tt.audit_event WHERE correlation_id = ? ORDER BY sequence_no")) {
            query.setObject(1, correlation);
            try (var rows = query.executeQuery()) {
                var events = new ArrayList<String>();
                while (rows.next()) {
                    events.add(rows.getString(1) + " " + rows.getString(2) + " " + rows.getString(3));
                }
                return events;
            }
        }
    }

    @Test
    void aRecipientSeesOnlyItsOwnCopiesWithTheQuotaLeftCountedFromTheJournal() throws Exception {
        var fixture = validated(3, false);
        var mine = copies.list(transactions, as(dest1, org));
        var copy = mine.stream().filter(c -> c.id().equals(fixture.copy1())).findFirst().orElseThrow();
        assertEquals(3, copy.rowCount());
        assertEquals(3, copy.remainingDownloads());
        assertTrue(copy.datasetName().startsWith("mesures-"));
        assertTrue(mine.stream().noneMatch(c -> c.id().equals(fixture.copy2())), "pas la copie d'un autre compte");
        assertTrue(copies.list(transactions, as(otherDest, otherOrg)).isEmpty());

        download(dest1, org, fixture.copy1(), link(dest1, fixture.copy1(), 1), UUID.randomUUID());
        var after = copies.list(transactions, as(dest1, org)).stream()
                .filter(c -> c.id().equals(fixture.copy1())).findFirst().orElseThrow();
        assertEquals(2, after.remainingDownloads());
    }

    @Test
    void aLinkStoresOnlyTheTokenHashAndTheDownloadIsTheExactCopy() throws Exception {
        var fixture = validated(3, false);
        UUID linkCorrelation = UUID.randomUUID();
        var created = copies.createLink(transactions, as(dest1, org), linkCorrelation, fixture.copy1(), JSON, body(2, 60));
        try (var db = migrator()) {
            assertEquals(HexFormatHolder.hex(DownloadTokens.hashOf(created.token()).orElseThrow()),
                    scalar(db, "SELECT encode(token_sha256, 'hex') FROM tt.download_link WHERE id = ?", created.id()));
            assertEquals("true", scalar(db, "SELECT (expires_at <= created_at + interval '60 minutes')::text"
                    + " FROM tt.download_link WHERE id = ?", created.id()));
            assertEquals("0", scalar(db, "SELECT count(*) FROM tt.download_link l WHERE l.id = ?"
                    + " AND position(?::text in l::text) > 0", created.id(), created.token()));
        }
        assertEquals(List.of("DOWNLOAD_LINK_CREATED " + dest1 + " " + fixture.copy1()), auditOf(linkCorrelation));

        UUID correlation = UUID.randomUUID();
        assertArrayEquals(CSV, download(dest1, org, fixture.copy1(), created.token(), correlation));
        assertEquals(1, downloads(fixture.copy1()));
        assertEquals(List.of("COPY_DOWNLOADED " + dest1 + " " + fixture.copy1()), auditOf(correlation));
    }

    @Test
    void refusalsAreUniformAuditedAndConsumeNothing() throws Exception {
        var fixture = validated(3, false);
        String token = link(dest1, fixture.copy1(), 3);

        record Attempt(UUID account, UUID organization, UUID copy, String token, String target) {}
        var attempts = List.of(
                new Attempt(dest1, org, fixture.copy1(), null, fixture.copy1().toString()),
                new Attempt(dest1, org, fixture.copy1(), "pas-un-jeton", fixture.copy1().toString()),
                new Attempt(dest1, org, fixture.copy1(), DownloadTokens.issue().text(), fixture.copy1().toString()),
                new Attempt(dest2, org, fixture.copy1(), token, fixture.copy1().toString()),
                new Attempt(dest1, org, fixture.copy2(), token, fixture.copy2().toString()),
                new Attempt(otherDest, otherOrg, fixture.copy1(), token, "null"),
                new Attempt(dest1, org, UUID.randomUUID(), token, "null"));
        for (var attempt : attempts) {
            UUID correlation = UUID.randomUUID();
            var refused = assertThrows(DistributionException.class, () -> download(attempt.account(),
                    attempt.organization(), attempt.copy(), attempt.token(), correlation), attempt.toString());
            assertEquals(Reason.NOT_FOUND, refused.reason());
            assertEquals(List.of("COPY_DOWNLOAD_REFUSED " + attempt.account() + " " + attempt.target()),
                    auditOf(correlation), attempt.toString());
        }
        assertEquals(0, downloads(fixture.copy1()));
        assertEquals(0, downloads(fixture.copy2()));
        assertArrayEquals(CSV, download(dest1, org, fixture.copy1(), token, UUID.randomUUID()), "le lien reste intact");
    }

    @Test
    void linksStayWithinTheQuotaAndBelongToTheRecipient() throws Exception {
        var fixture = validated(2, false);
        assertEquals(Reason.NOT_FOUND, assertThrows(DistributionException.class, () -> link(dest2, fixture.copy1(), 1)).reason());
        link(dest1, fixture.copy1(), 2);
        assertEquals(Reason.CONFLICT, assertThrows(DistributionException.class, () -> link(dest1, fixture.copy1(), 1)).reason());
    }

    @Test
    void aSingleUseLinkServesOnlyOneOfTwoConcurrentDownloads() throws Exception {
        var fixture = validated(5, false);
        String token = link(dest1, fixture.copy1(), 1);
        var start = new CountDownLatch(1);
        Callable<Boolean> attempt = () -> {
            start.await();
            try {
                assertArrayEquals(CSV, download(dest1, org, fixture.copy1(), token, UUID.randomUUID()));
                return true;
            } catch (DistributionException refused) {
                assertEquals(Reason.NOT_FOUND, refused.reason());
                return false;
            }
        };
        var pool = Executors.newFixedThreadPool(2);
        try {
            var first = pool.submit(attempt);
            var second = pool.submit(attempt);
            start.countDown();
            int served = (first.get(60, TimeUnit.SECONDS) ? 1 : 0) + (second.get(60, TimeUnit.SECONDS) ? 1 : 0);
            assertEquals(1, served);
        } finally {
            pool.shutdownNow();
        }
        assertEquals(1, downloads(fixture.copy1()));
    }

    @Test
    void anAlteredCopyIsNeitherConsumedNorSent() throws Exception {
        var fixture = validated(3, true);
        String token = link(dest1, fixture.copy1(), 1);
        UUID correlation = UUID.randomUUID();
        var refused = assertThrows(DistributionException.class,
                () -> download(dest1, org, fixture.copy1(), token, correlation));
        assertEquals(Reason.UNAVAILABLE, refused.reason());
        assertEquals(0, downloads(fixture.copy1()));
        assertEquals(List.of("COPY_DOWNLOAD_REFUSED " + dest1 + " " + fixture.copy1()), auditOf(correlation),
                "refus audité, aucun COPY_DOWNLOADED");
    }

    @Test
    void aRevokedDistributionIsNoLongerListedNorServed() throws Exception {
        var fixture = validated(3, false);
        String token = link(dest1, fixture.copy1(), 2);
        try (var db = application()) {
            long entry = Long.parseLong(scalar(db, "SELECT sequence_no FROM tt.append_registry_revocation(?,?,?)",
                    org, fixture.distribution(), owner));
            execute(db, "INSERT INTO tt.registry_signature(organization_id,sequence_no,key_id,signature) VALUES (?,?,?,?)",
                    org, entry, registryKey, random(64));
            execute(db, "UPDATE tt.distribution SET state = 'REVOKED', ended_by = ? WHERE id = ?", owner, fixture.distribution());
            db.commit();
        }
        assertTrue(copies.list(transactions, as(dest1, org)).stream().noneMatch(c -> c.id().equals(fixture.copy1())));
        assertEquals(Reason.NOT_FOUND, assertThrows(DistributionException.class,
                () -> download(dest1, org, fixture.copy1(), token, UUID.randomUUID())).reason());
        assertEquals(0, downloads(fixture.copy1()));
    }

    private static final class HexFormatHolder {
        static String hex(byte[] bytes) {
            return java.util.HexFormat.of().formatHex(bytes);
        }
    }
}
