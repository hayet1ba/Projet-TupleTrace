package tn.supcom.tupletrace.api.distribution;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.junit.jupiter.api.io.TempDir;
import tn.supcom.tupletrace.api.dataset.BusinessTransactions;
import tn.supcom.tupletrace.api.dataset.DatasetKeys;
import tn.supcom.tupletrace.api.dataset.ImportConfigParser;
import tn.supcom.tupletrace.api.dataset.MarkingKeys;
import tn.supcom.tupletrace.api.dataset.SegmentedAeadStore;
import tn.supcom.tupletrace.api.distribution.DistributionException.Reason;
import tn.supcom.tupletrace.domain.dataset.AttributeRole;
import tn.supcom.tupletrace.domain.dataset.DataType;
import tn.supcom.tupletrace.domain.dataset.DatasetAttribute;
import tn.supcom.tupletrace.domain.dataset.DatasetSchemaDefinition;
import tn.supcom.tupletrace.domain.dataset.DatasetStatus;
import tn.supcom.tupletrace.domain.dataset.NewDataset;
import tn.supcom.tupletrace.domain.dataset.NewDatasetProtection;
import tn.supcom.tupletrace.domain.dataset.NewDatasetVersion;
import tn.supcom.tupletrace.domain.dataset.Sha256Digest;
import tn.supcom.tupletrace.domain.dataset.VersionKind;
import tn.supcom.tupletrace.domain.dataset.jdbc.DatasetProtectionRepository;
import tn.supcom.tupletrace.domain.dataset.jdbc.DatasetRepository;
import tn.supcom.tupletrace.domain.dataset.jdbc.DatasetVersionRepository;
import tn.supcom.tupletrace.domain.distribution.DistributionState;
import tn.supcom.tupletrace.domain.distribution.RegistryEntry;
import tn.supcom.tupletrace.domain.distribution.jdbc.RecipientRepository;
import tn.supcom.tupletrace.qim.TupleTraceEngine;
import tn.supcom.tupletrace.qim.canonical.CanonicalSerializer;
import tn.supcom.tupletrace.qim.canonical.CanonicalTuple;
import tn.supcom.tupletrace.qim.canonical.CanonicalValue;
import tn.supcom.tupletrace.qim.detect.CopyIdentification;
import tn.supcom.tupletrace.qim.detect.Verdict;
import tn.supcom.tupletrace.qim.engine.Layer;
import tn.supcom.tupletrace.qim.engine.MarkingParameters;
import tn.supcom.tupletrace.qim.engine.MarkingPlanner;
import tn.supcom.tupletrace.qim.ingest.CsvFormat;
import tn.supcom.tupletrace.qim.ingest.CsvLimits;
import tn.supcom.tupletrace.security.AccessTokens;
import tn.supcom.tupletrace.security.TotpFactor;

import javax.crypto.KeyGenerator;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.DigestOutputStream;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Validation, registre signé et révocation sur la base PostgreSQL 17 jetable du profil postgres-it :
 * services réels, vraies clés temporaires (stockage AES, marquage, REGISTRY Ed25519 créée par keytool),
 * vrai moteur qim, fonctions et déclencheurs V14 et V16, compte tt_app. La version PROTECTED est produite
 * par le vrai moteur ({@code protect}) avec la clé de marquage dérivée comme en production. La validation
 * tourne dans un fil séparé (comme l'EJB asynchrone) ; le test interroge l'état avec un délai maximal.
 */
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class DistributionValidationIT {
    private static final String PASSWORD = "mot-de-passe-de-test-uniquement";
    private static final String JSON = "application/json";
    private static final int ROWS = 600;
    private static final Duration MAX_WAIT = Duration.ofMinutes(2);

    @TempDir static Path keyDir;
    @TempDir static Path dataDir;

    private final String url = required("TT_JDBC_URL");
    private final String migrationPassword = required("TT_MIGRATION_PASSWORD");
    private final String appPassword = required("TT_APP_PASSWORD");
    private final DatasetRepository datasets = new DatasetRepository();
    private final DatasetVersionRepository versions = new DatasetVersionRepository();
    private final ValidationTracker tracker = new ValidationTracker();
    private final DistributionPreparationService preparation = DistributionPreparationService.create();
    private final ExecutorService background = Executors.newCachedThreadPool();
    private ValidationResources resources;
    private DistributionValidationService validation;
    private SegmentedAeadStore store;
    private MarkingKeys marking;
    private String registryAlias;

    private UUID org;
    private UUID owner;
    private UUID owner2;
    private UUID manager;
    private UUID dual;
    private UUID dest1;
    private UUID dest2;
    private UUID profile1;
    private UUID profile2;
    private UUID investigator;
    private String reportAlias;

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

    private String asMigrator(String sql, Object... values) throws SQLException {
        try (var db = migrator()) {
            return scalar(db, sql, values);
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
                organization, "validation-" + UUID.randomUUID() + "@example.invalid"));
        for (var role : roles) {
            execute(db, "INSERT INTO tt.role_assignment(organization_id,user_id,role_name) VALUES (?,?,?)", organization, id, role);
        }
        return id;
    }

    private UUID profile(UUID account) throws SQLException {
        UUID id = UUID.randomUUID();
        try (var db = application()) {
            execute(db, "INSERT INTO tt.recipient(id,organization_id,user_id,purpose,valid_until,created_by)"
                    + " VALUES (?,?,?,'Étude',statement_timestamp() + interval '30 days',?)", id, org, account, manager);
            db.commit();
        }
        return id;
    }

    private static void writeSecretKeyStore(Path file, String alias) throws Exception {
        var keyStore = KeyStore.getInstance("PKCS12");
        keyStore.load(null, PASSWORD.toCharArray());
        var generator = KeyGenerator.getInstance("AES");
        generator.init(256);
        keyStore.setEntry(alias, new KeyStore.SecretKeyEntry(generator.generateKey()),
                new KeyStore.PasswordProtection(PASSWORD.toCharArray()));
        try (var out = Files.newOutputStream(file)) {
            keyStore.store(out, PASSWORD.toCharArray());
        }
    }

    /** Clé REGISTRY Ed25519 et son certificat, créés par keytool comme dans ops/registry/README.md. */
    private static void writeRegistryKeyStore(Path directory, String alias) throws Exception {
        var keytool = Path.of(System.getProperty("java.home"), "bin", "keytool").toString();
        var process = new ProcessBuilder(keytool, "-genkeypair", "-keyalg", "Ed25519", "-alias", alias,
                "-keystore", directory.resolve(alias + ".p12").toString(), "-storetype", "PKCS12",
                "-storepass", PASSWORD, "-keypass", PASSWORD, "-dname", "CN=TupleTrace registry test", "-validity", "2")
                .redirectErrorStream(true).start();
        process.getInputStream().readAllBytes();
        assertTrue(process.waitFor(60, TimeUnit.SECONDS));
        assertEquals(0, process.exitValue(), "keytool");
    }

    private PublicKey registryCertificateKey() throws Exception {
        var keyStore = KeyStore.getInstance("PKCS12");
        try (var in = Files.newInputStream(keyDir.resolve(registryAlias + ".p12"))) {
            keyStore.load(in, PASSWORD.toCharArray());
        }
        return keyStore.getCertificate(registryAlias).getPublicKey();
    }

    @BeforeAll
    void prepare() throws Exception {
        writeSecretKeyStore(keyDir.resolve(DatasetKeys.FILE_NAME), "tt-datasets-v1");
        writeSecretKeyStore(keyDir.resolve(MarkingKeys.FILE_NAME), "tt-marking-v1");
        registryAlias = "registry-it-" + UUID.randomUUID();
        writeRegistryKeyStore(keyDir, registryAlias);
        reportAlias = "report-it-" + UUID.randomUUID();
        writeRegistryKeyStore(keyDir, reportAlias);         // même procédure keytool Ed25519 (ops/investigation)
        var environment = Map.of("TT_KEY_DIR", keyDir.toString(), "TT_DATASET_DIR", dataDir.toString(),
                "TT_DATASET_KEYSTORE_PASSWORD", PASSWORD, "TT_MARKING_KEYSTORE_PASSWORD", PASSWORD,
                "TT_REGISTRY_KEYSTORE_PASSWORD", PASSWORD, "TT_VALIDATION_TIMEOUT_MINUTES", "5");
        resources = ValidationEnvironment.build(environment::get);
        validation = new DistributionValidationService(ValidationStore.jdbc(), tracker, () -> resources, Clock.systemUTC());
        store = new SegmentedAeadStore(dataDir, new DatasetKeys(keyDir, PASSWORD::toCharArray));
        marking = new MarkingKeys(keyDir, PASSWORD::toCharArray);
        try (var db = migrator()) {
            db.setAutoCommit(false);
            org = UUID.fromString(scalar(db, "INSERT INTO tt.organization(name,status) VALUES (?, 'ACTIVE') RETURNING id",
                    "Validation " + UUID.randomUUID()));
            owner = user(db, org, "PROPRIETAIRE");
            owner2 = user(db, org, "PROPRIETAIRE");
            manager = user(db, org, "GESTIONNAIRE");
            dual = user(db, org, "GESTIONNAIRE", "PROPRIETAIRE");
            dest1 = user(db, org, "DESTINATAIRE");
            dest2 = user(db, org, "DESTINATAIRE");
            investigator = user(db, org, "ENQUETEUR");
            execute(db, "INSERT INTO tt.signing_key_version(organization_id,purpose,version,store_alias,status)"
                    + " VALUES (?,'REGISTRY',1,?,'ACTIVE')", org, registryAlias);
            execute(db, "INSERT INTO tt.signing_key_version(organization_id,purpose,version,store_alias,status)"
                    + " VALUES (?,'REPORT',1,?,'ACTIVE')", org, reportAlias);
            db.commit();
        }
        profile1 = profile(dest1);
        profile2 = profile(dest2);
    }

    @AfterAll
    void stop() {
        background.shutdownNow();
    }

    // ------------------------------------------------------------------------------------------ fixtures

    private AccessTokens.Identity as(UUID subject, String scope, boolean recentMfa) {
        var proof = new TotpFactor.Proof(UUID.randomUUID(), Instant.now().minusSeconds(recentMfa ? 10 : 600), false);
        return new AccessTokens.Identity(subject, UUID.randomUUID(), Instant.now().plusSeconds(600), org, proof, scope);
    }

    private AccessTokens.Identity ownerIdentity(UUID subject) {
        return as(subject, "distributions:validate", true);
    }

    private record Protected(UUID dataset, UUID original, byte[] originalCsv) {}

    /**
     * Jeu protégé par le vrai moteur. {@code extremeFingerprint} : les cellules des lignes de la couche
     * FINGERPRINT valent 9,9 dans DECIMAL(2,1) au pas 0,5, de sorte qu'un bit 0 d'une copie exige un point
     * hors de portée (PRECISION_EXCEEDED, refus déterministe) alors que la protection, qui ne touche pas
     * ces lignes, réussit.
     */
    private Protected protectedDataset(boolean extremeFingerprint) throws Exception {
        UUID dataset = UUID.randomUUID();
        UUID original = UUID.randomUUID();
        var definition = new DatasetSchemaDefinition(1, List.of(
                new DatasetAttribute(1, "id", DataType.INTEGER, null, null, AttributeRole.CLE, BigDecimal.ZERO, null),
                extremeFingerprint
                        ? new DatasetAttribute(2, "t", DataType.DECIMAL, 2, 1, AttributeRole.ELIGIBLE,
                                new BigDecimal("0.5"), new BigDecimal("0.5"))
                        : new DatasetAttribute(2, "t", DataType.DECIMAL, 5, 2, AttributeRole.ELIGIBLE,
                                new BigDecimal("0.05"), new BigDecimal("0.01"))));
        var schema = ImportConfigParser.toQimSchema(definition, dataset);
        var parameters = new MarkingParameters(5);
        try (var derived = marking.version(1, org, dataset, original)) {
            var planner = new MarkingPlanner(derived.key(), schema, parameters);
            var csv = new StringBuilder("id,t\n");
            var random = new java.util.Random(dataset.getLeastSignificantBits());
            for (int i = 0; i < ROWS; i++) {
                String value;
                if (extremeFingerprint) {
                    var identity = CanonicalSerializer.serializeTuple(schema,
                            CanonicalTuple.of(Map.of(1, new CanonicalValue.IntegerValue(i))));
                    var placement = planner.placementOf(identity);
                    value = placement.isPresent() && placement.get().layer() == Layer.FINGERPRINT ? "9.9" : "1.0";
                } else {
                    value = BigDecimal.valueOf(random.nextInt(-4_000, 6_001), 2).toPlainString();
                }
                csv.append(i).append(',').append(value).append('\n');
            }
            byte[] originalCsv = csv.toString().getBytes(StandardCharsets.UTF_8);

            UUID protectedId = UUID.randomUUID();
            UUID storageId = UUID.randomUUID();
            var digest = MessageDigest.getInstance("SHA-256");
            int keyVersion;
            try (var out = Files.newOutputStream(dataDir.resolve(storageId + ".ttseg"));
                 var encrypted = store.encrypt(out, new SegmentedAeadStore.ObjectId(org, dataset, protectedId))) {
                new TupleTraceEngine(schema, CsvFormat.COMMA_DOT, CsvLimits.DEFAULT, parameters)
                        .protect(() -> new ByteArrayInputStream(originalCsv), derived.key(),
                                new DigestOutputStream(encrypted, digest));
                encrypted.finish();
                keyVersion = encrypted.keyVersion();
            }
            try (var db = application()) {
                datasets.insert(db, new NewDataset(dataset, org, "mesures-" + dataset + ".csv", owner));
                datasets.insertSchema(db, org, dataset, definition);
                versions.insert(db, new NewDatasetVersion(original, org, dataset, 1, 1, VersionKind.ORIGINAL, null, ROWS,
                        Sha256Digest.of(MessageDigest.getInstance("SHA-256").digest(originalCsv)), UUID.randomUUID(),
                        1, 1, owner));
                versions.insert(db, new NewDatasetVersion(protectedId, org, dataset, 2, 1, VersionKind.PROTECTED, original,
                        ROWS, Sha256Digest.of(digest.digest()), storageId, keyVersion, 1, owner));
                new DatasetProtectionRepository().insert(db, new NewDatasetProtection(UUID.randomUUID(), org, dataset,
                        original, protectedId, 1, 1, 5,
                        Sha256Digest.of(MessageDigest.getInstance("SHA-256").digest(originalCsv)), "{}", owner));
                datasets.changeStatus(db, org, dataset, DatasetStatus.IMPORTED, DatasetStatus.PROTECTED);
                db.commit();
            }
            return new Protected(dataset, original, originalCsv);
        }
    }

    private UUID prepare(UUID preparer, UUID dataset, List<UUID> profiles) {
        var body = profiles.stream().map(p -> "{\"recipientId\":\"" + p + "\",\"quota\":2}")
                .collect(Collectors.joining(",", "{\"datasetId\":\"" + dataset + "\",\"recipients\":[", "]}"));
        return preparation.prepare(transactions, as(preparer, "distributions:prepare", false), UUID.randomUUID(), JSON,
                new ByteArrayInputStream(body.getBytes(StandardCharsets.UTF_8))).distribution().id();
    }

    /** Lance la validation comme la ressource (start synchrone, run dans un autre fil), puis attend sa fin. */
    private DistributionState validateAndWait(UUID distribution, UUID correlation) throws Exception {
        var accepted = validation.start(transactions, ownerIdentity(owner), correlation, distribution);
        background.submit(() -> validation.run(transactions, accepted));
        return awaitEnd(distribution);
    }

    /** Interroge l'état (GET + état en mémoire) jusqu'à la fin de la validation, avec un délai maximal. */
    private DistributionState awaitEnd(UUID distribution) throws Exception {
        var deadline = Instant.now().plus(MAX_WAIT);
        var reader = ownerIdentity(owner);
        while (Instant.now().isBefore(deadline)) {
            if (!tracker.isRunning(distribution)) {
                return preparation.get(transactions, reader, distribution).distribution().state();
            }
            TimeUnit.MILLISECONDS.sleep(50);    // intervalle d'interrogation ; la borne est MAX_WAIT
        }
        throw new AssertionError("validation non terminée après " + MAX_WAIT);
    }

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

    private Set<String> files() throws Exception {
        try (var list = Files.list(dataDir)) {
            return list.map(p -> p.getFileName().toString()).collect(Collectors.toSet());
        }
    }

    private List<UUID> copiesOf(UUID distribution) throws SQLException {
        try (var db = migrator(); var query = db.prepareStatement(
                "SELECT id FROM tt.distribution_copy WHERE distribution_id = ? ORDER BY id")) {
            query.setObject(1, distribution);
            try (var rows = query.executeQuery()) {
                var ids = new ArrayList<UUID>();
                while (rows.next()) {
                    ids.add(rows.getObject(1, UUID.class));
                }
                return ids;
            }
        }
    }

    private void assertRegistryIntactAndSigned() throws Exception {
        assertNull(asMigrator("SELECT tt.registry_verify(?)::text", org), "registry_verify renvoie NULL");
        var certificate = registryCertificateKey();
        try (var db = migrator(); var query = db.prepareStatement("""
                SELECT e.sequence_no, e.entry_hash, s.signature FROM tt.registry_entry e
                JOIN tt.registry_signature s ON s.organization_id = e.organization_id AND s.sequence_no = e.sequence_no
                WHERE e.organization_id = ?""")) {
            query.setObject(1, org);
            try (var rows = query.executeQuery()) {
                int signed = 0;
                while (rows.next()) {
                    var entry = new RegistryEntry(org, rows.getLong(1), rows.getBytes(2));
                    assertTrue(RegistrySigner.verify(certificate, entry, rows.getBytes(3)), "signature " + rows.getLong(1));
                    signed++;
                }
                assertTrue(signed > 0);
            }
        }
    }

    // ------------------------------------------------------------------------------------------ tests

    @Test
    void aValidationGeneratesSignedIndividualCopiesThatTheRecipientsDownload() throws Exception {
        var data = protectedDataset(false);
        UUID distribution = prepare(manager, data.dataset(), List.of(profile1, profile2));
        UUID correlation = UUID.randomUUID();
        var before = files();
        assertEquals(DistributionState.VALIDATED, validateAndWait(distribution, correlation));
        assertEquals(new ValidationTracker.Status(false, null), tracker.status(distribution));
        assertEquals(List.of("DISTRIBUTION_VALIDATED " + owner + " " + distribution), auditOf(correlation));
        var copies = copiesOf(distribution);
        assertEquals(2, copies.size());
        assertRegistryIntactAndSigned();
        var created = new java.util.HashSet<>(files());
        created.removeAll(before);
        assertEquals(2, created.size(), "deux fichiers de copie, aucun temporaire");
        assertTrue(created.stream().allMatch(name -> name.endsWith(".ttseg")));

        // Téléchargement par le flux de 3b-3, puis identification de la copie par le moteur.
        var copyService = new CopyService(CopyStore.jdbc(), () -> CopyContents.of(store));
        var recipient = new AccessTokens.Identity(dest1, UUID.randomUUID(), Instant.now().plusSeconds(600), org, null,
                "copies:download");
        var own = copyService.list(transactions, recipient);
        assertEquals(1, own.size());
        UUID copy = own.getFirst().id();
        var link = copyService.createLink(transactions, recipient, UUID.randomUUID(), copy, JSON,
                new ByteArrayInputStream("{\"maxUses\":1,\"ttlMinutes\":10}".getBytes(StandardCharsets.UTF_8)));
        var out = new ByteArrayOutputStream();
        copyService.download(transactions, recipient, UUID.randomUUID(), Optional.of(copy), link.token()).writeTo(out);
        String downloaded = out.toString(StandardCharsets.UTF_8);
        assertEquals(ROWS + 1, downloaded.lines().count());
        assertNotEquals(new String(data.originalCsv(), StandardCharsets.UTF_8), downloaded, "jamais l'original");

        var schema = ImportConfigParser.toQimSchema(new DatasetSchemaDefinition(1, List.of(
                new DatasetAttribute(1, "id", DataType.INTEGER, null, null, AttributeRole.CLE, BigDecimal.ZERO, null),
                new DatasetAttribute(2, "t", DataType.DECIMAL, 5, 2, AttributeRole.ELIGIBLE,
                        new BigDecimal("0.05"), new BigDecimal("0.01")))), data.dataset());
        var engine = new TupleTraceEngine(schema, CsvFormat.COMMA_DOT, CsvLimits.DEFAULT, new MarkingParameters(5));
        try (var derived = marking.version(1, org, data.dataset(), data.original())) {
            var bytes = downloaded.getBytes(StandardCharsets.UTF_8);
            assertEquals(Verdict.POSITIF, engine.detect(new ByteArrayInputStream(bytes), derived.key()).verdict());
            var identified = engine.identify(new ByteArrayInputStream(bytes), derived.key(), copies);
            assertEquals(CopyIdentification.Verdict.IDENTIFIEE, identified.verdict());
            assertEquals(copy, identified.copyId());
        }
    }

    /**
     * Enquête de bout en bout sur la base : une copie téléchargée par le destinataire 1 fuit (lignes dans un
     * autre ordre) ; l'enquêteur retrouve la copie et son destinataire dans le registre signé, le rapport est
     * signé par la clé REPORT et vérifiable avec son certificat, l'audit INVESTIGATION_COMPLETED est écrit,
     * l'extrait temporaire est supprimé, et une autre organisation ne voit pas le jeu (404, sans audit).
     */
    @Test
    void anInvestigatorTracesALeakedCopyToItsRecipientWithASignedReport() throws Exception {
        var data = protectedDataset(false);
        UUID distribution = prepare(manager, data.dataset(), List.of(profile1, profile2));
        assertEquals(DistributionState.VALIDATED, validateAndWait(distribution, UUID.randomUUID()));
        var copyService = new CopyService(CopyStore.jdbc(), () -> CopyContents.of(store));
        var recipient = new AccessTokens.Identity(dest1, UUID.randomUUID(), Instant.now().plusSeconds(600), org, null,
                "copies:download");
        var ofThisDistribution = copiesOf(distribution);
        UUID copy = copyService.list(transactions, recipient).stream().map(c -> c.id())
                .filter(ofThisDistribution::contains).findFirst().orElseThrow();
        var link = copyService.createLink(transactions, recipient, UUID.randomUUID(), copy, JSON,
                new ByteArrayInputStream("{\"maxUses\":1,\"ttlMinutes\":10}".getBytes(StandardCharsets.UTF_8)));
        var out = new ByteArrayOutputStream();
        copyService.download(transactions, recipient, UUID.randomUUID(), Optional.of(copy), link.token()).writeTo(out);
        var lines = new ArrayList<>(out.toString(StandardCharsets.UTF_8).lines().toList());
        var leak = new StringBuilder(lines.removeFirst()).append('\n');
        java.util.Collections.reverse(lines);
        lines.forEach(line -> leak.append(line).append('\n'));

        var environment = Map.of("TT_KEY_DIR", keyDir.toString(), "TT_DATASET_DIR", dataDir.toString(),
                "TT_DATASET_KEYSTORE_PASSWORD", PASSWORD, "TT_MARKING_KEYSTORE_PASSWORD", PASSWORD,
                "TT_REGISTRY_KEYSTORE_PASSWORD", PASSWORD, "TT_REPORT_KEYSTORE_PASSWORD", PASSWORD);
        var investigations = tn.supcom.tupletrace.api.investigation.InvestigationService.fromEnvironment(environment::get);
        var who = new AccessTokens.Identity(investigator, UUID.randomUUID(), Instant.now().plusSeconds(600), org, null,
                "investigations:run");
        UUID correlation = UUID.randomUUID();
        var before = files();
        var signed = investigations.investigate(transactions, who, correlation, data.dataset(), "text/csv",
                new ByteArrayInputStream(leak.toString().getBytes(StandardCharsets.UTF_8)));

        var report = signed.report();
        assertEquals("COPY_IDENTIFIED", report.get("conclusion"));
        @SuppressWarnings("unchecked")
        var identified = (Map<String, Object>) ((Map<String, Object>) report.get("identification")).get("copy");
        assertEquals(copy.toString(), identified.get("copyId"));
        assertEquals(profile1.toString(), identified.get("recipientId"));
        assertEquals(dest1.toString(), identified.get("recipientUserId"));
        assertEquals(distribution.toString(), identified.get("distributionId"));
        @SuppressWarnings("unchecked")
        var registry = (Map<String, Object>) identified.get("registry");
        assertEquals(Boolean.TRUE, registry.get("signatureVerified"), "entrée du registre revérifiée");
        assertEquals(Boolean.FALSE, registry.get("corrected"));
        @SuppressWarnings("unchecked")
        var seal = (Map<String, Object>) report.get("seal");
        assertEquals("NOT_EXPECTED", seal.get("status"), "protection sans sceau (scheme_version 1)");

        // Signature du rapport vérifiée hors du service, avec le certificat REPORT (ops/investigation/README.md).
        var keyStore = KeyStore.getInstance("PKCS12");
        try (var in = Files.newInputStream(keyDir.resolve(reportAlias + ".p12"))) {
            keyStore.load(in, PASSWORD.toCharArray());
        }
        var verifier = java.security.Signature.getInstance("Ed25519");
        verifier.initVerify(keyStore.getCertificate(reportAlias).getPublicKey());
        verifier.update("TupleTrace investigation report v1".getBytes(StandardCharsets.US_ASCII));
        verifier.update((byte) 0);
        verifier.update(signed.reportBytes());
        assertTrue(verifier.verify(signed.signature()), "rapport signé par la clé REPORT de l'organisation");

        assertEquals(List.of("INVESTIGATION_COMPLETED " + investigator + " " + data.dataset()), auditOf(correlation));
        assertEquals(before, files(), "l'extrait temporaire chiffré est supprimé");

        // Sans le rôle ENQUETEUR (donc sans la permission V20), tt.rbac_allowed refuse la remise : 403, aucun
        // rapport, ACCESS_DENIED audité, extrait supprimé.
        var notInvestigator = new AccessTokens.Identity(owner, UUID.randomUUID(), Instant.now().plusSeconds(600), org,
                null, "investigations:run");
        UUID deniedCorrelation = UUID.randomUUID();
        var forbidden = assertThrows(tn.supcom.tupletrace.api.investigation.InvestigationException.class,
                () -> investigations.investigate(transactions, notInvestigator, deniedCorrelation, data.dataset(),
                        "text/csv", new ByteArrayInputStream(leak.toString().getBytes(StandardCharsets.UTF_8))));
        assertEquals(tn.supcom.tupletrace.api.investigation.InvestigationException.Reason.FORBIDDEN, forbidden.reason());
        assertEquals(List.of("ACCESS_DENIED " + owner + " " + data.dataset()), auditOf(deniedCorrelation));
        assertEquals(before, files());

        // Isolation : un enquêteur d'une autre organisation ne voit pas le jeu (404), et rien n'est audité.
        UUID otherOrg;
        UUID foreigner;
        try (var db = migrator()) {
            otherOrg = UUID.fromString(scalar(db, "INSERT INTO tt.organization(name,status) VALUES (?, 'ACTIVE') RETURNING id",
                    "Autre " + UUID.randomUUID()));
            foreigner = user(db, otherOrg, "ENQUETEUR");
        }
        var outsider = new AccessTokens.Identity(foreigner, UUID.randomUUID(), Instant.now().plusSeconds(600), otherOrg,
                null, "investigations:run");
        UUID refusedCorrelation = UUID.randomUUID();
        var refused = assertThrows(tn.supcom.tupletrace.api.investigation.InvestigationException.class,
                () -> investigations.investigate(transactions, outsider, refusedCorrelation, data.dataset(), "text/csv",
                        new ByteArrayInputStream(leak.toString().getBytes(StandardCharsets.UTF_8))));
        assertEquals(tn.supcom.tupletrace.api.investigation.InvestigationException.Reason.NOT_FOUND, refused.reason());
        assertEquals(List.of(), auditOf(refusedCorrelation));
        assertEquals(before, files());
    }

    @Test
    void twoSimultaneousValidationsOnlyOneStarts() throws Exception {
        var data = protectedDataset(false);
        UUID distribution = prepare(manager, data.dataset(), List.of(profile1));
        var start = new CountDownLatch(1);
        Callable<Object> attempt = () -> {
            start.await();
            try {
                return validation.start(transactions, ownerIdentity(owner), UUID.randomUUID(), distribution);
            } catch (DistributionException refused) {
                return refused.reason();
            }
        };
        var first = background.submit(attempt);
        var second = background.submit(attempt);
        start.countDown();
        var results = List.of(first.get(60, TimeUnit.SECONDS), second.get(60, TimeUnit.SECONDS));
        assertEquals(1, results.stream().filter(r -> r == Reason.CONFLICT).count(), results.toString());
        var accepted = (DistributionValidationService.Accepted) results.stream()
                .filter(r -> r instanceof DistributionValidationService.Accepted).findFirst().orElseThrow();
        background.submit(() -> validation.run(transactions, accepted));
        assertEquals(DistributionState.VALIDATED, awaitEnd(distribution));
    }

    @Test
    void thePreparerCannotValidateAndTheRefusalIsAudited() throws Exception {
        var data = protectedDataset(false);
        UUID distribution = prepare(dual, data.dataset(), List.of(profile1));
        UUID correlation = UUID.randomUUID();
        var refused = assertThrows(DistributionException.class,
                () -> validation.start(transactions, ownerIdentity(dual), correlation, distribution));
        assertEquals(Reason.FORBIDDEN, refused.reason());
        assertEquals(List.of("ACCESS_DENIED " + dual + " " + distribution), auditOf(correlation));
        assertFalse(tracker.isRunning(distribution));
    }

    @Test
    void aValidationWithoutRecentMfaIsRefused() throws Exception {
        var data = protectedDataset(false);
        UUID distribution = prepare(manager, data.dataset(), List.of(profile1));
        var refused = assertThrows(DistributionException.class, () -> validation.start(transactions,
                as(owner, "distributions:validate", false), UUID.randomUUID(), distribution));
        assertEquals(Reason.FORBIDDEN, refused.reason());
        assertEquals("PENDING", asMigrator("SELECT state FROM tt.distribution WHERE id = ?", distribution));
    }

    @Test
    void aDeterministicEngineRefusalFailsTheDistributionWithoutAnActor() throws Exception {
        var data = protectedDataset(true);
        UUID distribution = prepare(manager, data.dataset(), List.of(profile1, profile2));
        UUID correlation = UUID.randomUUID();
        var before = files();
        assertEquals(DistributionState.FAILED, validateAndWait(distribution, correlation));
        assertEquals("TOLERANCE_EXCEEDED", tracker.status(distribution).lastFailure());
        try (var db = migrator()) {
            assertEquals("TOLERANCE_EXCEEDED|null", scalar(db,
                    "SELECT failure_code || '|' || coalesce(ended_by::text, 'null') FROM tt.distribution WHERE id = ?",
                    distribution), "FAILED avec ended_by NULL accepté par V14");
        }
        assertEquals(List.of("DISTRIBUTION_FAILED " + owner + " " + distribution), auditOf(correlation));
        assertTrue(copiesOf(distribution).isEmpty());
        assertEquals(before, files(), "fichiers de la validation supprimés");
    }

    @Test
    void aRecipientRevokedBeforeValidationLeavesTheDistributionPending() throws Exception {
        UUID account;
        try (var db = migrator()) {
            account = user(db, org, "DESTINATAIRE");
        }
        UUID transient_ = profile(account);
        var data = protectedDataset(false);
        UUID distribution = prepare(manager, data.dataset(), List.of(profile1, transient_));
        try (var db = application()) {
            assertTrue(new RecipientRepository().revoke(db, org, transient_));
            db.commit();
        }
        UUID correlation = UUID.randomUUID();
        var before = files();
        assertEquals(DistributionState.PENDING, validateAndWait(distribution, correlation));
        assertEquals(new ValidationTracker.Status(false, "REFUSED"), tracker.status(distribution));
        assertTrue(copiesOf(distribution).isEmpty());
        assertTrue(auditOf(correlation).isEmpty());
        assertEquals(before, files(), "fichiers de la validation supprimés");
    }

    @Test
    void anOwnerRevokesAValidatedDistributionAndItsCopiesAreNoLongerServed() throws Exception {
        var data = protectedDataset(false);
        UUID distribution = prepare(manager, data.dataset(), List.of(profile2));
        assertEquals(DistributionState.VALIDATED, validateAndWait(distribution, UUID.randomUUID()));
        var copyService = new CopyService(CopyStore.jdbc(), () -> CopyContents.of(store));
        var recipient = new AccessTokens.Identity(dest2, UUID.randomUUID(), Instant.now().plusSeconds(600), org, null,
                "copies:download");
        UUID copy = copiesOf(distribution).getFirst();
        var link = copyService.createLink(transactions, recipient, UUID.randomUUID(), copy, JSON,
                new ByteArrayInputStream("{\"maxUses\":2,\"ttlMinutes\":10}".getBytes(StandardCharsets.UTF_8)));

        assertEquals(Reason.FORBIDDEN, assertThrows(DistributionException.class, () -> validation.revoke(transactions,
                as(owner2, "distributions:validate", false), UUID.randomUUID(), distribution)).reason(), "MFA récente");
        UUID correlation = UUID.randomUUID();
        validation.revoke(transactions, ownerIdentity(owner2), correlation, distribution);
        assertEquals("REVOKED", asMigrator("SELECT state FROM tt.distribution WHERE id = ?", distribution));
        assertEquals(List.of("DISTRIBUTION_REVOKED " + owner2 + " " + distribution), auditOf(correlation));
        assertEquals("1", asMigrator("""
                SELECT count(*) FROM tt.registry_entry e JOIN tt.registry_signature s
                  ON s.organization_id = e.organization_id AND s.sequence_no = e.sequence_no
                WHERE e.organization_id = ? AND e.distribution_id = ? AND e.entry_type = 'DISTRIBUTION_REVOKED'""",
                org, distribution));
        assertRegistryIntactAndSigned();
        assertEquals(Reason.NOT_FOUND, assertThrows(DistributionException.class, () -> copyService.download(
                transactions, recipient, UUID.randomUUID(), Optional.of(copy), link.token())).reason());
        assertEquals(Reason.CONFLICT, assertThrows(DistributionException.class, () -> validation.revoke(transactions,
                ownerIdentity(owner2), UUID.randomUUID(), distribution)).reason());
    }

    @Test
    void anOwnerCancelsAPendingDistribution() throws Exception {
        var data = protectedDataset(false);
        UUID distribution = prepare(manager, data.dataset(), List.of(profile1));
        var cancelled = preparation.cancel(transactions, ownerIdentity(owner), UUID.randomUUID(), distribution);
        assertEquals(DistributionState.FAILED, cancelled.distribution().state());
        assertEquals("CANCELLED|" + owner, asMigrator(
                "SELECT failure_code || '|' || ended_by FROM tt.distribution WHERE id = ?", distribution));
    }
}
