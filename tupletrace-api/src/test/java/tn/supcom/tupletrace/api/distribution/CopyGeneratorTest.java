package tn.supcom.tupletrace.api.distribution;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import tn.supcom.tupletrace.api.dataset.DatasetKeys;
import tn.supcom.tupletrace.api.dataset.ImportConfigParser;
import tn.supcom.tupletrace.api.dataset.MarkingKeys;
import tn.supcom.tupletrace.api.dataset.SegmentedAeadStore;
import tn.supcom.tupletrace.domain.dataset.AttributeRole;
import tn.supcom.tupletrace.domain.dataset.DataType;
import tn.supcom.tupletrace.domain.dataset.DatasetAttribute;
import tn.supcom.tupletrace.domain.dataset.DatasetSchemaDefinition;
import tn.supcom.tupletrace.domain.distribution.DistributionState;
import tn.supcom.tupletrace.domain.distribution.RegistryEntry;
import tn.supcom.tupletrace.domain.distribution.StoredCopy;
import tn.supcom.tupletrace.domain.distribution.ValidationSource;
import tn.supcom.tupletrace.domain.distribution.jdbc.ValidationRepository.SigningKey;
import tn.supcom.tupletrace.qim.TupleTraceEngine;
import tn.supcom.tupletrace.qim.detect.CopyIdentification;
import tn.supcom.tupletrace.qim.detect.Verdict;
import tn.supcom.tupletrace.qim.engine.MarkingKey;
import tn.supcom.tupletrace.qim.engine.MarkingParameters;
import tn.supcom.tupletrace.qim.ingest.CsvFormat;
import tn.supcom.tupletrace.qim.ingest.CsvLimits;

import javax.crypto.KeyGenerator;
import java.io.ByteArrayInputStream;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.DigestOutputStream;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Random;
import java.util.UUID;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Le travail lourd de la validation, sans base : vraie version PROTECTED chiffrée, vraie clé de marquage
 * dérivée comme en production, copies individualisées et chiffrées, puis relecture par le flux de 3b-3 ;
 * et la vraie clé REGISTRY Ed25519 créée par keytool.
 */
class CopyGeneratorTest {
    private static final String PASSWORD = "mot-de-passe-de-test-uniquement";
    private static final int ROWS = 600;

    @TempDir Path keyDir;
    @TempDir Path dataDir;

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

    private static final DatasetSchemaDefinition SCHEMA = new DatasetSchemaDefinition(1, List.of(
            new DatasetAttribute(1, "id", DataType.INTEGER, null, null, AttributeRole.CLE, BigDecimal.ZERO, null),
            new DatasetAttribute(2, "t", DataType.DECIMAL, 5, 2, AttributeRole.ELIGIBLE,
                    new BigDecimal("0.05"), new BigDecimal("0.01"))));

    @Test
    void copiesAreIndividualizedEncryptedAndServableWithTheProtectionKey() throws Exception {
        writeSecretKeyStore(keyDir.resolve(DatasetKeys.FILE_NAME), "tt-datasets-v1");
        writeSecretKeyStore(keyDir.resolve(MarkingKeys.FILE_NAME), "tt-marking-v1");
        var store = new SegmentedAeadStore(dataDir, new DatasetKeys(keyDir, PASSWORD::toCharArray));
        var marking = new MarkingKeys(keyDir, PASSWORD::toCharArray);
        UUID org = UUID.randomUUID();
        UUID dataset = UUID.randomUUID();
        UUID original = UUID.randomUUID();
        UUID protectedId = UUID.randomUUID();
        var schema = ImportConfigParser.toQimSchema(SCHEMA, dataset);
        var parameters = new MarkingParameters(5);

        var csv = new StringBuilder("id,t\n");
        var random = new Random(4);
        for (int i = 0; i < ROWS; i++) {
            csv.append(i).append(',').append(BigDecimal.valueOf(random.nextInt(-4_000, 6_001), 2).toPlainString()).append('\n');
        }
        byte[] originalCsv = csv.toString().getBytes(StandardCharsets.UTF_8);
        String storageRef = UUID.randomUUID() + ".ttseg";
        var digest = MessageDigest.getInstance("SHA-256");
        int keyVersion;
        try (var derived = marking.version(1, org, dataset, original);
             var out = Files.newOutputStream(dataDir.resolve(storageRef));
             var encrypted = store.encrypt(out, new SegmentedAeadStore.ObjectId(org, dataset, protectedId))) {
            new TupleTraceEngine(schema, CsvFormat.COMMA_DOT, CsvLimits.DEFAULT, parameters)
                    .protect(() -> new ByteArrayInputStream(originalCsv), derived.key(), new DigestOutputStream(encrypted, digest));
            encrypted.finish();
            keyVersion = encrypted.keyVersion();
        }
        var recipients = List.of(UUID.randomUUID(), UUID.randomUUID());
        var source = new ValidationSource(UUID.randomUUID(), org, dataset, DistributionState.PENDING, UUID.randomUUID(),
                protectedId, storageRef, keyVersion, 1, digest.digest(), ROWS, 1, true, original, 1, 1, 5, recipients);

        var files = new ArrayList<Path>();
        List<CopyGenerator.Generated> copies;
        try (MarkingKey key = marking.version(1, org, dataset, original).key()) {
            copies = CopyGenerator.encrypted(store).generate(source, schema, key, Instant.now().plusSeconds(600),
                    Clock.systemUTC(), files);
        }
        assertEquals(2, copies.size());
        assertEquals(copies.stream().map(CopyGenerator.Generated::file).toList(), files, "seuls les fichiers définitifs");
        try (var list = Files.list(dataDir)) {
            assertTrue(list.noneMatch(p -> p.getFileName().toString().endsWith(".tmp")));
        }

        var contents = CopyContents.of(store);
        var texts = new ArrayList<byte[]>();
        for (var generated : copies) {
            var copy = generated.copy();
            assertEquals(recipients.get(copies.indexOf(generated)), copy.recipientId());
            assertEquals(protectedId, copy.sourceVersionId());
            assertEquals(1, copy.markingKeyVersion());
            byte[] plain;
            try (var in = contents.open(new StoredCopy(copy.id(), org, source.distributionId(), dataset,
                    copy.contentSha256(), copy.storageRef(), copy.keyVersion(), copy.formatVersion()))) {
                plain = in.readAllBytes();
            }
            assertArrayEquals(MessageDigest.getInstance("SHA-256").digest(plain), copy.contentSha256());
            texts.add(plain);
        }
        assertFalse(java.util.Arrays.equals(texts.get(0), texts.get(1)), "deux copies différentes");

        var engine = new TupleTraceEngine(schema, CsvFormat.COMMA_DOT, CsvLimits.DEFAULT, parameters);
        var ids = copies.stream().map(g -> g.copy().id()).toList();
        try (var derived = marking.version(1, org, dataset, original)) {
            for (int i = 0; i < 2; i++) {
                assertEquals(Verdict.POSITIF, engine.detect(new ByteArrayInputStream(texts.get(i)), derived.key()).verdict());
                var identified = engine.identify(new ByteArrayInputStream(texts.get(i)), derived.key(), ids);
                assertEquals(CopyIdentification.Verdict.IDENTIFIEE, identified.verdict());
                assertEquals(ids.get(i), identified.copyId());
            }
        }

        // Une autre clé de marquage : la source n'est pas protégée par elle, aucune copie.
        var otherFiles = new ArrayList<Path>();
        try (var other = MarkingKey.generate()) {
            var refused = assertThrows(tn.supcom.tupletrace.qim.engine.MarkingRefusedException.class,
                    () -> CopyGenerator.encrypted(store).generate(source, schema, other, Instant.now().plusSeconds(600),
                            Clock.systemUTC(), otherFiles));
            assertEquals(tn.supcom.tupletrace.qim.engine.MarkingRefusedException.Code.SOURCE_NOT_PROTECTED, refused.code());
        }
        // Délai dépassé avant la première copie.
        try (MarkingKey key = marking.version(1, org, dataset, original).key()) {
            var late = assertThrows(ValidationFailure.class, () -> CopyGenerator.encrypted(store).generate(source, schema,
                    key, Instant.now().minusSeconds(1), Clock.systemUTC(), new ArrayList<>()));
            assertEquals(ValidationFailure.Code.TIMEOUT, late.code());
        }
    }

    @Test
    void theRegistryKeyCreatedByKeytoolSignsAndVerifies() throws Exception {
        String alias = "registry-test-" + UUID.randomUUID();
        var keytool = Path.of(System.getProperty("java.home"), "bin", "keytool").toString();
        var process = new ProcessBuilder(keytool, "-genkeypair", "-keyalg", "Ed25519", "-alias", alias,
                "-keystore", keyDir.resolve(alias + ".p12").toString(), "-storetype", "PKCS12",
                "-storepass", PASSWORD, "-keypass", PASSWORD, "-dname", "CN=TupleTrace registry test", "-validity", "2")
                .redirectErrorStream(true).start();
        process.getInputStream().readAllBytes();
        assertTrue(process.waitFor(60, TimeUnit.SECONDS));
        assertEquals(0, process.exitValue());

        UUID keyId = UUID.randomUUID();
        var signer = RegistrySigner.open(keyDir, PASSWORD::toCharArray, new SigningKey(keyId, alias));
        assertEquals(keyId, signer.keyId());
        var entry = new RegistryEntry(UUID.randomUUID(), 7, new byte[32]);
        byte[] signature = signer.sign(entry);

        var keyStore = KeyStore.getInstance("PKCS12");
        try (var in = Files.newInputStream(keyDir.resolve(alias + ".p12"))) {
            keyStore.load(in, PASSWORD.toCharArray());
        }
        assertTrue(RegistrySigner.verify(keyStore.getCertificate(alias).getPublicKey(), entry, signature));

        assertThrows(java.io.IOException.class,
                () -> RegistrySigner.open(keyDir, "faux"::toCharArray, new SigningKey(keyId, alias)));
        for (var invalid : new String[] {"../" + alias, ".cache", "a/b"}) {
            assertThrows(GeneralSecurityException.class,
                    () -> RegistrySigner.open(keyDir, PASSWORD::toCharArray, new SigningKey(keyId, invalid)), invalid);
        }
        // Une clé de chiffrement (AES) sous l'alias n'est pas une clé REGISTRY.
        writeSecretKeyStore(keyDir.resolve("aes-only.p12"), "aes-only");
        assertThrows(GeneralSecurityException.class,
                () -> RegistrySigner.open(keyDir, PASSWORD::toCharArray, new SigningKey(keyId, "aes-only")));
    }
}
