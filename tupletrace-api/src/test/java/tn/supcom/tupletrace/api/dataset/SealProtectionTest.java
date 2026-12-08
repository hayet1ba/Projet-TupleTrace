package tn.supcom.tupletrace.api.dataset;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import tn.supcom.tupletrace.api.dataset.DatasetProtectionException.Reason;
import tn.supcom.tupletrace.domain.dataset.Dataset;
import tn.supcom.tupletrace.domain.dataset.DatasetStatus;
import tn.supcom.tupletrace.domain.dataset.DatasetVersion;
import tn.supcom.tupletrace.domain.dataset.NewDatasetVersion;
import tn.supcom.tupletrace.domain.dataset.Sha256Digest;
import tn.supcom.tupletrace.domain.dataset.VersionKind;
import tn.supcom.tupletrace.domain.distribution.jdbc.ValidationRepository.SigningKey;
import tn.supcom.tupletrace.qim.TupleTraceEngine;
import tn.supcom.tupletrace.qim.detect.SealReading;
import tn.supcom.tupletrace.qim.engine.MarkingParameters;
import tn.supcom.tupletrace.qim.ingest.CsvFormat;
import tn.supcom.tupletrace.qim.ingest.CsvLimits;
import tn.supcom.tupletrace.security.AccessTokens;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Le sceau à la protection, de bout en bout sans base : vraie clé SEAL Ed25519 créée par keytool (procédure
 * de ops/seal/README.md), vraie clé de marquage, version PROTECTED chiffrée, puis relecture du sceau dans
 * cette version et vérification de sa signature avec le certificat.
 */
class SealProtectionTest {
    private static final String JSON = "application/json";

    @TempDir Path keyDir;
    @TempDir Path dataDir;

    private final UUID org = UUID.randomUUID();
    private final UUID owner = UUID.randomUUID();
    private final UUID datasetId = UUID.randomUUID();
    private final UUID sealKeyId = UUID.randomUUID();
    private SegmentedAeadStore store;
    private MarkingKeys marking;
    private DatasetProtectionServiceTest.MemoryLedger ledger;
    private byte[] originalSha256;

    @BeforeEach
    void prepare() throws Exception {
        store = new SegmentedAeadStore(dataDir, ImportFixtures.keys(keyDir, 1));
        marking = ImportFixtures.markingKeys(keyDir, 1);
        ledger = new DatasetProtectionServiceTest.MemoryLedger();
    }

    /** Stocke un original chiffré de {@code rows} lignes, comme après un import. */
    private void storeOriginal(int rows) throws Exception {
        byte[] csv = new ImportFixtures.GeneratedCsv(rows).readAllBytes();
        originalSha256 = MessageDigest.getInstance("SHA-256").digest(csv);
        UUID versionId = UUID.randomUUID();
        UUID storageId = UUID.randomUUID();
        int keyVersion;
        try (var out = Files.newOutputStream(dataDir.resolve(storageId + ".ttseg"));
             var encrypted = store.encrypt(out, new SegmentedAeadStore.ObjectId(org, datasetId, versionId))) {
            encrypted.write(csv);
            encrypted.finish();
            keyVersion = encrypted.keyVersion();
        }
        ledger.dataset = new Dataset(datasetId, org, "mesures.csv", DatasetStatus.IMPORTED, owner, Instant.EPOCH);
        ledger.schema = ImportConfigParser.parse(ImportFixtures.SENSOR_CONFIG.getBytes(StandardCharsets.UTF_8))
                .definition();
        ledger.original = new DatasetVersion(new NewDatasetVersion(versionId, org, datasetId, 1, 1,
                VersionKind.ORIGINAL, null, rows, Sha256Digest.of(originalSha256), storageId, keyVersion,
                SegmentedAeadStore.FORMAT_VERSION, owner), Instant.EPOCH);
    }

    private String keytool(String alias) throws Exception {
        var keytool = Path.of(System.getProperty("java.home"), "bin", "keytool").toString();
        String password = new String(ImportFixtures.PASSWORD);
        var process = new ProcessBuilder(keytool, "-genkeypair", "-keyalg", "Ed25519", "-alias", alias,
                "-keystore", keyDir.resolve(alias + ".p12").toString(), "-storetype", "PKCS12",
                "-storepass", password, "-keypass", password, "-dname", "CN=TupleTrace seal test", "-validity", "2")
                .redirectErrorStream(true).start();
        process.getInputStream().readAllBytes();
        assertTrue(process.waitFor(60, TimeUnit.SECONDS));
        assertEquals(0, process.exitValue());
        return alias;
    }

    private ProtectionStorage storageWithSealKeys() {
        return ProtectionStorage.of(store, marking,
                alias -> Ed25519Keys.open(keyDir, ImportFixtures.PASSWORD::clone, alias));
    }

    private DatasetProtectionService.ProtectionResult protect(ProtectionStorage storage, String body) {
        var who = new AccessTokens.Identity(owner, UUID.randomUUID(), Instant.now().plusSeconds(300), org, null,
                "datasets:protect");
        return new DatasetProtectionService(ledger, new ImportLimiter(4), () -> storage).protect(
                new DatasetProtectionServiceTest.Transactions(ledger), who, UUID.randomUUID(), datasetId, JSON,
                new ByteArrayInputStream(body.getBytes(StandardCharsets.UTF_8)));
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> seal(DatasetProtectionService.ProtectionResult result) {
        return (Map<String, Object>) result.quality().get("seal");
    }

    @Test
    void aLargeDatasetCarriesASealSignedByTheOrganizationAndVerifiableWithItsCertificate() throws Exception {
        storeOriginal(80_000);
        String alias = keytool("seal-test-v1");
        ledger.sealKey = Optional.of(new SigningKey(sealKeyId, alias));

        var result = protect(storageWithSealKeys(), "{\"gamma\": 2}");

        assertEquals("EMBEDDED", seal(result).get("status"));
        assertEquals(sealKeyId.toString(), seal(result).get("keyId"));
        assertEquals(2, ledger.insertedProtection.schemeVersion(), "algorithme avec sceau");
        assertTrue(ledger.insertedProtection.qualityReport().contains("\"seal\""), "état du sceau enregistré");

        // Relecture du sceau dans la version PROTECTED enregistrée, avec la clé de marquage de la protection.
        var version = ledger.insertedVersion;
        byte[] protectedCsv;
        try (var in = store.open(version.storageRef(), new SegmentedAeadStore.ObjectId(org, datasetId, version.id()),
                version.keyVersion())) {
            protectedCsv = in.readAllBytes();
        }
        var schema = ImportConfigParser.toQimSchema(ledger.schema, datasetId);
        var engine = new TupleTraceEngine(schema, CsvFormat.COMMA_DOT, CsvLimits.DEFAULT, new MarkingParameters(2));
        SealReading reading;
        try (var key = marking.version(ledger.insertedProtection.markingKeyVersion(), org, datasetId,
                ledger.original.content().id())) {
            reading = engine.readSeal(new ByteArrayInputStream(protectedCsv), key.key());
        }
        assertEquals(SealReading.Status.RECOVERED, reading.status());
        byte[] content = reading.content().orElseThrow();

        // Le certificat de la clé SEAL (racine de confiance) vérifie la signature ; les champs désignent ce jeu.
        var keyStore = KeyStore.getInstance("PKCS12");
        try (var in = Files.newInputStream(keyDir.resolve(alias + ".p12"))) {
            keyStore.load(in, ImportFixtures.PASSWORD.clone());
        }
        var certificateKey = keyStore.getCertificate(alias).getPublicKey();
        assertTrue(SealContent.verify(certificateKey, content));
        assertTrue(SealContent.carries(certificateKey, content));
        var fields = SealContent.parse(content);
        assertEquals(SealContent.FORMAT, fields.format());
        assertEquals(datasetId, fields.datasetId());
        assertTrue(fields.ownedBy(org));
        assertTrue(fields.sealsOriginal(originalSha256));
        assertTrue(fields.signedWith(sealKeyId));
        assertFalse(fields.sealedAt().isAfter(Instant.now()));
    }

    @Test
    void aSmallDatasetIsProtectedWithoutSealAndSaysSo() throws Exception {
        storeOriginal(400);
        ledger.sealKey = Optional.of(new SigningKey(sealKeyId, keytool("seal-small-v1")));
        var result = protect(storageWithSealKeys(), "{}");
        assertEquals("INSUFFICIENT_CAPACITY", seal(result).get("status"));
        assertNull(seal(result).get("keyId"));
        assertEquals(1, ledger.insertedProtection.schemeVersion(), "couche SEAL intacte : algorithme 1");
    }

    @Test
    void withoutSealKeyTheDatasetIsProtectedWithoutSeal() throws Exception {
        storeOriginal(400);
        var result = protect(ProtectionStorage.of(store, marking), "{}");
        assertEquals(Map.of("status", "NO_SEAL_KEY"), seal(result));
        assertEquals(1, ledger.insertedProtection.schemeVersion());
    }

    @Test
    void aDeclaredSealKeyThatCannotBeOpenedFailsClosed() throws Exception {
        storeOriginal(400);
        ledger.sealKey = Optional.of(new SigningKey(sealKeyId, "seal-absent-v1"));
        for (var storage : new ProtectionStorage[] {ProtectionStorage.of(store, marking), storageWithSealKeys()}) {
            var refused = assertThrows(DatasetProtectionException.class, () -> protect(storage, "{}"));
            assertEquals(Reason.UNAVAILABLE, refused.reason());
        }
        assertNull(ledger.insertedProtection, "rien d'enregistré");
        assertEquals(DatasetStatus.IMPORTED, ledger.dataset.status());
        try (var files = Files.list(dataDir)) {
            assertEquals(1, files.count(), "seul l'original reste : aucun fichier temporaire ni protégé");
        }
    }
}
