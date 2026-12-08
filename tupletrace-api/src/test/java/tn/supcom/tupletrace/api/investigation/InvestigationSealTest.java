package tn.supcom.tupletrace.api.investigation;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import tn.supcom.tupletrace.api.dataset.BusinessTransactions;
import tn.supcom.tupletrace.api.dataset.DatasetKeys;
import tn.supcom.tupletrace.api.dataset.ImportConfigParser;
import tn.supcom.tupletrace.api.dataset.MarkingKeys;
import tn.supcom.tupletrace.api.dataset.SealContent;
import tn.supcom.tupletrace.api.dataset.SegmentedAeadStore;
import tn.supcom.tupletrace.domain.dataset.AttributeRole;
import tn.supcom.tupletrace.domain.dataset.DataType;
import tn.supcom.tupletrace.domain.dataset.DatasetAttribute;
import tn.supcom.tupletrace.domain.dataset.DatasetSchemaDefinition;
import tn.supcom.tupletrace.domain.distribution.jdbc.ValidationRepository.SigningKey;
import tn.supcom.tupletrace.domain.investigation.InvestigationTarget;
import tn.supcom.tupletrace.domain.investigation.IssuedCopy;
import tn.supcom.tupletrace.qim.TupleTraceEngine;
import tn.supcom.tupletrace.qim.engine.MarkingKey;
import tn.supcom.tupletrace.qim.engine.MarkingParameters;
import tn.supcom.tupletrace.qim.ingest.CsvFormat;
import tn.supcom.tupletrace.qim.ingest.CsvLimits;
import tn.supcom.tupletrace.security.AccessTokens;

import javax.crypto.KeyGenerator;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.math.BigDecimal;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.sql.Connection;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Random;
import java.util.UUID;
import java.util.function.Function;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Enquête sur un jeu protégé avec sceau (BF-STG-02), sans base : vraie protection avec sceau signé par une clé
 * SEAL Ed25519, vraies copies individualisées, puis lecture et vérification du sceau dans l'extrait. 80 000
 * lignes avec γ = 2 : assez pour que le sceau soit inséré (voir docs/qim-sceau.md).
 */
class InvestigationSealTest {
    private static final String PASSWORD = "mot-de-passe-de-test-uniquement";
    private static final int ROWS = 80_000;
    private static final DatasetSchemaDefinition SCHEMA = new DatasetSchemaDefinition(1, List.of(
            new DatasetAttribute(1, "id", DataType.INTEGER, null, null, AttributeRole.CLE, BigDecimal.ZERO, null),
            new DatasetAttribute(2, "t", DataType.DECIMAL, 5, 2, AttributeRole.ELIGIBLE,
                    new BigDecimal("0.05"), new BigDecimal("0.01"))));

    @TempDir static Path keyDir;
    @TempDir static Path dataDir;

    private static final UUID ORG = UUID.randomUUID();
    private static final UUID DATASET = UUID.randomUUID();
    private static final UUID SEAL_KEY_ID = UUID.randomUUID();
    private static final UUID REPORT_KEY_ID = UUID.randomUUID();
    private static final Clock CLOCK = Clock.fixed(Instant.parse("2026-12-05T12:00:00Z"), ZoneOffset.UTC);

    private static MarkingKeys marking;
    private static SegmentedAeadStore spoolStore;
    private static KeyPair sealKeys;
    private static KeyPair registryKeys;
    private static KeyPair reportKeys;
    private static byte[] originalSha256;
    private static InvestigationTarget target;
    private static final List<UUID> copyIds = new ArrayList<>();
    private static final List<String> copies = new ArrayList<>();
    private static final List<IssuedCopy> registry = new ArrayList<>();

    @BeforeAll
    static void protectWithSealAndDistribute() throws Exception {
        writeSecretKeyStore(keyDir.resolve(DatasetKeys.FILE_NAME), "tt-datasets-v1");
        writeSecretKeyStore(keyDir.resolve(MarkingKeys.FILE_NAME), "tt-marking-v1");
        marking = new MarkingKeys(keyDir, PASSWORD::toCharArray);
        spoolStore = new SegmentedAeadStore(dataDir, new DatasetKeys(keyDir, PASSWORD::toCharArray));
        var ed = KeyPairGenerator.getInstance("Ed25519");
        sealKeys = ed.generateKeyPair();
        registryKeys = ed.generateKeyPair();
        reportKeys = ed.generateKeyPair();

        var csv = new StringBuilder("id,t\n");
        var random = new Random(12);
        for (int i = 0; i < ROWS; i++) {
            csv.append(i).append(',').append(BigDecimal.valueOf(random.nextInt(-4_000, 6_001), 2).toPlainString())
                    .append('\n');
        }
        byte[] original = csv.toString().getBytes(StandardCharsets.UTF_8);
        originalSha256 = MessageDigest.getInstance("SHA-256").digest(original);
        target = new InvestigationTarget(UUID.randomUUID(), ORG, DATASET, UUID.randomUUID(), UUID.randomUUID(), 2, 1,
                2, 1, 2, Instant.parse("2026-12-04T10:00:00Z"), originalSha256);

        byte[] content = SealContent.build(DATASET, ORG, originalSha256, CLOCK.instant(), SEAL_KEY_ID,
                sealKeys.getPrivate(), sealKeys.getPublic());
        var engine = engine();
        var out = new ByteArrayOutputStream();
        try (var key = key()) {
            var protection = engine.protect(() -> new ByteArrayInputStream(original), key, out, content);
            assertEquals(TupleTraceEngine.SealOutcome.Status.EMBEDDED, protection.seal().status());
        }
        byte[] protectedCsv = out.toByteArray();
        UUID distribution = UUID.randomUUID();
        for (int i = 0; i < 2; i++) {
            UUID copyId = UUID.randomUUID();
            var copy = new ByteArrayOutputStream();
            try (var key = key()) {
                engine.individualize(() -> new ByteArrayInputStream(protectedCsv), key, copyId, copy);
            }
            copyIds.add(copyId);
            copies.add(copy.toString(StandardCharsets.UTF_8));
            registry.add(issued(copyId, distribution, i + 1));
        }
    }

    // ------------------------------------------------------------------------------------------ tests

    @Test
    void aLeakedCopyRevealsItsRecipientAndTheVerifiedSealOfItsOwner() {
        var report = investigate(sample(copies.get(1), 0.75, 3), List.of(new SigningKey(SEAL_KEY_ID, "seal-v1")),
                alias -> sealKeys.getPublic());
        assertEquals("COPY_IDENTIFIED", report.get("conclusion"));
        var seal = seal(report);
        assertEquals("RECOVERED", seal.get("status"));
        var content = content(seal);
        assertEquals(SEAL_KEY_ID.toString(), content.get("keyId"));
        assertEquals(DATASET.toString(), content.get("datasetId"));
        assertEquals(CLOCK.instant().toString(), content.get("sealedAt"));
        for (var check : List.of("signatureVerified", "publicKeyMatchesCertificate", "datasetMatches",
                "organizationMatches", "originalMatches", "consistent")) {
            assertEquals(Boolean.TRUE, content.get(check), check);
        }
    }

    @Test
    void aSmallExtractStillIdentifiesTheCopyButCannotReadTheSeal() {
        var report = investigate(sample(copies.get(0), 0.40, 4), List.of(new SigningKey(SEAL_KEY_ID, "seal-v1")),
                alias -> sealKeys.getPublic());
        assertEquals("COPY_IDENTIFIED", report.get("conclusion"), "le sceau ne change pas la conclusion");
        assertEquals("INSUFFICIENT_DATA", seal(report).get("status"));
        assertNull(seal(report).get("content"));
    }

    @Test
    void aSealSignedByAnUnknownKeyIsReadButNotTrusted() {
        var report = investigate(sample(copies.get(1), 0.75, 5), List.of(), alias -> {
            throw new AssertionError("aucun certificat à ouvrir");
        });
        var content = content(seal(report));
        assertNull(content.get("keyId"));
        assertEquals(Boolean.FALSE, content.get("signatureVerified"));
        assertEquals(Boolean.FALSE, content.get("consistent"));
        assertEquals("COPY_IDENTIFIED", report.get("conclusion"));
    }

    @Test
    void anotherCertificateRejectsTheSignatureAndTheCarriedKey() throws Exception {
        var other = KeyPairGenerator.getInstance("Ed25519").generateKeyPair().getPublic();
        var report = investigate(sample(copies.get(1), 0.75, 6), List.of(new SigningKey(SEAL_KEY_ID, "seal-v1")),
                alias -> other);
        var content = content(seal(report));
        assertEquals(Boolean.FALSE, content.get("signatureVerified"));
        assertEquals(Boolean.FALSE, content.get("publicKeyMatchesCertificate"));
        assertEquals(Boolean.FALSE, content.get("consistent"));
    }

    @Test
    void aSealOfAnotherOriginalIsFlaggedAsInconsistent() {
        byte[] otherSha = originalSha256.clone();
        otherSha[0] ^= 1;
        var report = investigate(sample(copies.get(0), 0.75, 7), List.of(new SigningKey(SEAL_KEY_ID, "seal-v1")),
                alias -> sealKeys.getPublic(), withOriginal(otherSha));
        var content = content(seal(report));
        assertEquals(Boolean.TRUE, content.get("signatureVerified"), "signature valide…");
        assertEquals(Boolean.FALSE, content.get("originalMatches"), "…mais elle désigne un autre original");
        assertEquals(Boolean.FALSE, content.get("consistent"));
    }

    // ------------------------------------------------------------------------------------------ outils

    private static Map<String, Object> investigate(String extract, List<SigningKey> sealKeyList,
                                                   Function<String, PublicKey> certificates) {
        return investigate(extract, sealKeyList, certificates, target);
    }

    private static Map<String, Object> investigate(String extract, List<SigningKey> sealKeyList,
                                                   Function<String, PublicKey> certificates,
                                                   InvestigationTarget protection) {
        var store = new InvestigationStore() {
            @Override
            public boolean datasetExists(Connection db, UUID organization, UUID dataset) {
                return ORG.equals(organization) && DATASET.equals(dataset);
            }

            @Override
            public List<InvestigationTarget> protections(Connection db, UUID organization, UUID dataset, int limit) {
                return List.of(protection);
            }

            @Override
            public Optional<DatasetSchemaDefinition> schema(Connection db, UUID organization, UUID dataset, int v) {
                return Optional.of(SCHEMA);
            }

            @Override
            public List<IssuedCopy> issuedCopies(Connection db, UUID organization, UUID dataset, UUID version, int l) {
                return registry;
            }

            @Override
            public Optional<SigningKey> reportKey(Connection db, UUID organization) {
                return Optional.of(new SigningKey(REPORT_KEY_ID, "report-v1"));
            }

            @Override
            public List<SigningKey> sealKeys(Connection db, UUID organization) {
                return sealKeyList;
            }

            @Override
            public boolean investigationAllowed(Connection db, UUID subject, UUID organization) {
                return true;
            }
        };
        var resources = new InvestigationResources() {
            @Override
            public MarkingKey markingKey(InvestigationTarget t) throws IOException, GeneralSecurityException {
                return key();
            }

            @Override
            public ReportSigner reportSigner(SigningKey key) {
                return new ReportSigner(key.keyId(), reportKeys.getPrivate(), reportKeys.getPublic());
            }

            @Override
            public PublicKey registryPublicKey(String storeAlias) {
                return registryKeys.getPublic();
            }

            @Override
            public PublicKey sealPublicKey(String storeAlias) {
                assertEquals("seal-v1", storeAlias);
                return certificates.apply(storeAlias);
            }

            @Override
            public SegmentedAeadStore spoolStore() {
                return spoolStore;
            }
        };
        BusinessTransactions transactions = new BusinessTransactions() {
            @Override
            public <T> T run(Work<T> work) throws Exception {
                return work.run(null);
            }
        };
        var service = new InvestigationService(store, (db, who, outcome, dataset, correlation) -> { }, new InvestigationLimiter(),
                () -> resources, CLOCK);
        var who = new AccessTokens.Identity(UUID.randomUUID(), UUID.randomUUID(), CLOCK.instant().plusSeconds(600), ORG,
                null, "investigations:run");
        return service.investigate(transactions, who, UUID.randomUUID(), DATASET, "text/csv",
                new ByteArrayInputStream(extract.getBytes(StandardCharsets.UTF_8))).report();
    }

    private static InvestigationTarget withOriginal(byte[] sha) {
        return new InvestigationTarget(target.protectionId(), ORG, DATASET, target.sourceVersionId(),
                target.protectedVersionId(), 2, 1, 2, 1, 2, target.protectedAt(), sha);
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> seal(Map<String, Object> report) {
        return (Map<String, Object>) report.get("seal");
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> content(Map<String, Object> seal) {
        return (Map<String, Object>) seal.get("content");
    }

    private static MarkingKey key() throws IOException, GeneralSecurityException {
        return marking.version(1, ORG, DATASET, target.sourceVersionId()).key();
    }

    private static TupleTraceEngine engine() {
        return new TupleTraceEngine(ImportConfigParser.toQimSchema(SCHEMA, DATASET), CsvFormat.COMMA_DOT,
                CsvLimits.DEFAULT, new MarkingParameters(2));
    }

    private static String sample(String csv, double keep, long seed) {
        var random = new Random(seed);
        var lines = csv.split("\n");
        var out = new StringBuilder(lines[0]).append('\n');
        for (int i = 1; i < lines.length; i++) {
            if (random.nextDouble() < keep) {
                out.append(lines[i]).append('\n');
            }
        }
        return out.toString();
    }

    /** Entrée COPY_ISSUED signée comme en production (même message que RegistrySigner). */
    private static IssuedCopy issued(UUID copyId, UUID distribution, long sequenceNo) throws GeneralSecurityException {
        byte[] entryHash = new byte[32];
        new Random(sequenceNo).nextBytes(entryHash);
        byte[] label = "TupleTrace registry v1".getBytes(StandardCharsets.US_ASCII);
        byte[] message = ByteBuffer.allocate(label.length + 1 + 16 + 8 + 32).put(label).put((byte) 0)
                .putLong(ORG.getMostSignificantBits()).putLong(ORG.getLeastSignificantBits())
                .putLong(sequenceNo).put(entryHash).array();
        var signer = Signature.getInstance("Ed25519");
        signer.initSign(registryKeys.getPrivate());
        signer.update(message);
        return new IssuedCopy(copyId, distribution, UUID.randomUUID(), UUID.randomUUID(), sequenceNo, entryHash,
                new byte[32], signer.sign(), UUID.randomUUID(), "registry-v1", false);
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
}
