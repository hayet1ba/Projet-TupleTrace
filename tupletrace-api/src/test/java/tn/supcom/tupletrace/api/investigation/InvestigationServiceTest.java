package tn.supcom.tupletrace.api.investigation;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import tn.supcom.tupletrace.api.dataset.BusinessTransactions;
import tn.supcom.tupletrace.api.dataset.DatasetKeys;
import tn.supcom.tupletrace.api.dataset.ImportConfigParser;
import tn.supcom.tupletrace.api.dataset.JsonText;
import tn.supcom.tupletrace.api.dataset.MarkingKeys;
import tn.supcom.tupletrace.api.dataset.SegmentedAeadStore;
import tn.supcom.tupletrace.api.investigation.InvestigationException.Reason;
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
import java.io.InputStream;
import java.math.BigDecimal;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PublicKey;
import java.security.Signature;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Random;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

/**
 * L'enquête de bout en bout, sans base : vraie protection QIM et vraies copies individualisées (clé de
 * marquage dérivée comme en production), extrait gardé chiffré, vraies paires Ed25519 pour le registre et
 * le rapport. Seules les lectures en base sont remplacées par une version en mémoire.
 */
class InvestigationServiceTest {
    private static final String PASSWORD = "mot-de-passe-de-test-uniquement";
    private static final int ROWS = 3000;
    private static final DatasetSchemaDefinition SCHEMA = new DatasetSchemaDefinition(1, List.of(
            new DatasetAttribute(1, "id", DataType.INTEGER, null, null, AttributeRole.CLE, BigDecimal.ZERO, null),
            new DatasetAttribute(2, "t", DataType.DECIMAL, 5, 2, AttributeRole.ELIGIBLE,
                    new BigDecimal("0.05"), new BigDecimal("0.01"))));

    @TempDir Path keyDir;
    @TempDir Path dataDir;

    private final UUID org = UUID.randomUUID();
    private final UUID dataset = UUID.randomUUID();
    private final UUID investigator = UUID.randomUUID();
    private final Clock clock = Clock.fixed(Instant.parse("2026-12-05T10:00:00Z"), ZoneOffset.UTC);

    private MarkingKeys marking;
    private SegmentedAeadStore spoolStore;
    private KeyPair registryKeys;
    private KeyPair reportKeys;
    private final UUID reportKeyId = UUID.randomUUID();
    private final UUID registryKeyId = UUID.randomUUID();

    private byte[] originalCsv;
    private byte[] protectedCsv;
    private InvestigationTarget current;      // la protection des copies
    private InvestigationTarget older;        // une autre protection du même jeu (autre clé)
    private final List<UUID> copyIds = new ArrayList<>();
    private final List<byte[]> copies = new ArrayList<>();
    private final List<IssuedCopy> registry = new ArrayList<>();

    private final Store store = new Store();
    private final AtomicInteger audits = new AtomicInteger();
    private final AtomicInteger denials = new AtomicInteger();
    private boolean auditFails;

    @BeforeEach
    void protectAndDistribute() throws Exception {
        writeSecretKeyStore(keyDir.resolve(DatasetKeys.FILE_NAME), "tt-datasets-v1");
        writeSecretKeyStore(keyDir.resolve(MarkingKeys.FILE_NAME), "tt-marking-v1");
        marking = new MarkingKeys(keyDir, PASSWORD::toCharArray);
        spoolStore = new SegmentedAeadStore(dataDir, new DatasetKeys(keyDir, PASSWORD::toCharArray));
        var ed = KeyPairGenerator.getInstance("Ed25519");
        registryKeys = ed.generateKeyPair();
        reportKeys = ed.generateKeyPair();

        var csv = new StringBuilder("id,t\n");
        var random = new Random(11);
        for (int i = 0; i < ROWS; i++) {
            csv.append(i).append(',').append(BigDecimal.valueOf(random.nextInt(-4_000, 6_001), 2).toPlainString())
                    .append('\n');
        }
        originalCsv = csv.toString().getBytes(StandardCharsets.UTF_8);
        current = target(Instant.parse("2026-12-04T10:00:00Z"));
        older = target(Instant.parse("2026-12-01T10:00:00Z"));
        var engine = engine();
        var out = new ByteArrayOutputStream();
        try (var key = key(current)) {
            engine.protect(() -> new ByteArrayInputStream(originalCsv), key, out);
        }
        protectedCsv = out.toByteArray();
        UUID distribution = UUID.randomUUID();
        for (int i = 0; i < 3; i++) {
            UUID copyId = UUID.randomUUID();
            var copy = new ByteArrayOutputStream();
            try (var key = key(current)) {
                engine.individualize(() -> new ByteArrayInputStream(protectedCsv), key, copyId, copy);
            }
            copyIds.add(copyId);
            copies.add(copy.toByteArray());
            registry.add(issued(copyId, distribution, i + 1, false, true));
        }
        store.protections.add(current);
        store.protections.add(older);
        store.copies.put(current.protectedVersionId(), registry);
        store.copies.put(older.protectedVersionId(), List.of());
    }

    // ------------------------------------------------------------------------------------ conclusions

    @Test
    void identifiesTheCopyAfterRowAndColumnPermutationAndSampling() throws Exception {
        byte[] extract = swapColumnsAndShuffle(copies.get(1), 1500, 5);

        var signed = service().investigate(new Transactions(), who(), UUID.randomUUID(), dataset, "text/csv; charset=utf-8",
                new ByteArrayInputStream(extract));

        var report = signed.report();
        assertEquals("COPY_IDENTIFIED", report.get("conclusion"), () -> JsonText.write(report));
        @SuppressWarnings("unchecked")
        var identification = (Map<String, Object>) report.get("identification");
        @SuppressWarnings("unchecked")
        var copy = (Map<String, Object>) identification.get("copy");
        assertEquals(copyIds.get(1).toString(), copy.get("copyId"));
        assertEquals(registry.get(1).recipientId().toString(), copy.get("recipientId"));
        @SuppressWarnings("unchecked")
        var entry = (Map<String, Object>) copy.get("registry");
        assertEquals(Boolean.TRUE, entry.get("signatureVerified"));
        assertEquals(3, identification.get("candidates"));
        @SuppressWarnings("unchecked")
        var seal = (Map<String, Object>) report.get("seal");
        assertEquals("NOT_EXPECTED", seal.get("status"), "protection sans sceau (scheme_version 1) : pas de lecture");

        @SuppressWarnings("unchecked")
        var detection = (Map<String, Object>) report.get("detection");
        assertEquals(2, detection.get("comparisons"), "deux protections testées");
        assertEquals(5e-7, (Double) detection.get("correctedThreshold"), 1e-12);

        // Les octets signés sont exactement le JSON du rapport, et la signature se vérifie hors du service.
        assertArrayEquals(JsonText.write(report).getBytes(StandardCharsets.UTF_8), signed.reportBytes());
        assertTrue(ReportSigner.verify(reportKeys.getPublic(), signed.reportBytes(), signed.signature()));
        var tampered = signed.reportBytes();
        tampered[10] ^= 1;
        assertFalse(ReportSigner.verify(reportKeys.getPublic(), tampered, signed.signature()));
        var body = signed.toJson();
        assertArrayEquals(signed.reportBytes(), Base64.getDecoder().decode((String) body.get("signedReport")));

        @SuppressWarnings("unchecked")
        var extractInfo = (Map<String, Object>) report.get("extract");
        assertEquals((long) extract.length, extractInfo.get("bytes"));
        assertEquals(sha256Hex(extract), extractInfo.get("sha256"));
        assertEquals(1, audits.get());
        assertNoFileLeft();
        assertFalse(new String(signed.reportBytes(), StandardCharsets.UTF_8).contains(",-"),
                "aucune valeur de l'extrait dans le rapport");
    }

    @Test
    void theOriginalUnmarkedDataGivesNoMark() throws Exception {
        var signed = investigate(originalCsv);
        assertEquals("NO_MARK", signed.report().get("conclusion"));
        assertNull(signed.report().get("identification"));
        assertEquals(1, audits.get());
    }

    @Test
    void theProtectedVersionIsRecognizedButNoCopyIsAccused() throws Exception {
        var signed = investigate(protectedCsv);
        assertEquals("MARK_RECOGNIZED", signed.report().get("conclusion"));
    }

    /**
     * Collusion de deux destinataires (copies 0 et 2, une ligne sur deux). Mesure faite pendant le lot
     * (40 tirages, 600 lignes) : 12 mélanges désignent l'un des deux complices, aucun la copie 1, innocente.
     * C'est la propriété exigée : on peut retrouver un vrai complice, on n'accuse jamais un innocent.
     */
    @Test
    void aMixOfTwoCopiesNeverAccusesTheInnocentRecipient() throws Exception {
        var mixed = new StringBuilder("id,t\n");
        var first = lines(copies.get(0));
        var second = lines(copies.get(2));
        for (int i = 0; i < first.size(); i++) {
            mixed.append(i % 2 == 0 ? first.get(i) : second.get(i)).append('\n');
        }
        var report = investigate(mixed.toString().getBytes(StandardCharsets.UTF_8)).report();
        if ("COPY_IDENTIFIED".equals(report.get("conclusion"))) {
            @SuppressWarnings("unchecked")
            var copy = (Map<String, Object>) ((Map<String, Object>) report.get("identification")).get("copy");
            assertNotEquals(copyIds.get(1).toString(), copy.get("copyId"), "jamais la copie innocente");
            assertTrue(List.of(copyIds.get(0).toString(), copyIds.get(2).toString()).contains(copy.get("copyId")));
        } else {
            assertEquals("MARK_RECOGNIZED", report.get("conclusion"), () -> JsonText.write(report));
        }
    }

    @Test
    void aTinyExtractIsIndeterminate() throws Exception {
        var tiny = new StringBuilder("id,t\n");
        lines(copies.get(0)).subList(0, 8).forEach(line -> tiny.append(line).append('\n'));
        var signed = investigate(tiny.toString().getBytes(StandardCharsets.UTF_8));
        assertEquals("INDETERMINATE", signed.report().get("conclusion"));
        assertTrue(((List<?>) signed.report().get("reasons")).contains("INSUFFICIENT_BITS"));
    }

    @Test
    void anUnverifiableRegistrySignatureBlocksTheAttribution() throws Exception {
        var forged = issued(copyIds.get(1), registry.get(1).distributionId(), 2, false, false);
        store.copies.put(current.protectedVersionId(), List.of(registry.get(0), forged, registry.get(2)));
        var signed = investigate(copies.get(1));
        assertEquals("MARK_RECOGNIZED", signed.report().get("conclusion"));
        assertEquals(List.of("REGISTRY_SIGNATURE_NOT_VERIFIED"), signed.report().get("reasons"));
    }

    @Test
    void aCorrectedRegistryEntryBlocksTheAttribution() throws Exception {
        var corrected = issued(copyIds.get(1), registry.get(1).distributionId(), 2, true, true);
        store.copies.put(current.protectedVersionId(), List.of(registry.get(0), corrected, registry.get(2)));
        var signed = investigate(copies.get(1));
        assertEquals("MARK_RECOGNIZED", signed.report().get("conclusion"));
        assertEquals(List.of("REGISTRY_ENTRY_CORRECTED"), signed.report().get("reasons"));
    }

    @Test
    void aProtectionWithoutIssuedCopyIsRecognizedWithoutAttribution() throws Exception {
        store.copies.put(current.protectedVersionId(), List.of());
        var signed = investigate(copies.get(0));
        assertEquals("MARK_RECOGNIZED", signed.report().get("conclusion"));
        assertEquals(List.of("NO_COPY_ISSUED"), signed.report().get("reasons"));
    }

    // ------------------------------------------------------------------------------------ refus

    @Test
    void refusalsAreClosedAndLeaveNoFile() {
        assertRefused(Reason.UNSUPPORTED_MEDIA_TYPE, () -> service().investigate(new Transactions(), who(),
                UUID.randomUUID(), dataset, "application/json", new ByteArrayInputStream(copies.get(0))));
        assertRefused(Reason.NOT_FOUND, () -> service().investigate(new Transactions(), who(), UUID.randomUUID(),
                UUID.randomUUID(), "text/csv", new ByteArrayInputStream(copies.get(0))));
        store.protectionsHidden = true;
        assertRefused(Reason.NOT_PROTECTED, () -> investigate(copies.get(0)));
        store.protectionsHidden = false;
        store.noReportKey = true;
        assertRefused(Reason.UNAVAILABLE, () -> investigate(copies.get(0)));
        store.noReportKey = false;
        auditFails = true;
        assertRefused(Reason.UNAVAILABLE, () -> investigate(copies.get(0)));
        assertEquals(0, audits.get());
        assertNoFileLeft();
    }

    /**
     * La permission est retirée pendant le calcul : la remise la revérifie, aucun rapport ne sort (403),
     * le refus est audité (ACCESS_DENIED) et pas l'enquête terminée, et l'extrait temporaire est supprimé.
     */
    @Test
    void aPermissionRevokedDuringTheComputationBlocksTheReport() {
        store.permissionRevoked = true;
        assertRefused(Reason.FORBIDDEN, () -> investigate(copies.get(1)));
        assertEquals(0, audits.get(), "pas d'INVESTIGATION_COMPLETED");
        assertEquals(1, denials.get(), "ACCESS_DENIED audité");
        assertNoFileLeft();
    }

    /**
     * SR-AUZ-04 : le jeton a expiré, ou le jeton ou la session ont été révoqués pendant le calcul. La remise le
     * revérifie : 401, aucun rapport, ACCESS_DENIED audité, extrait supprimé.
     */
    @Test
    void aTokenThatBecameInvalidDuringTheComputationBlocksTheReport() {
        var refused = assertThrows(InvestigationException.class, () -> service().investigate(new Transactions(), who(),
                UUID.randomUUID(), dataset, "text/csv", new ByteArrayInputStream(copies.get(1)), db -> false));
        assertEquals(Reason.UNAUTHORIZED, refused.reason());
        assertEquals(401, refused.reason().status());
        assertEquals(0, audits.get());
        assertEquals(1, denials.get());
        assertNoFileLeft();
    }

    /** La permission est revérifiée avant le jeton : une permission retirée donne 403 même si le jeton a expiré. */
    @Test
    void thePermissionIsCheckedBeforeTheToken() {
        store.permissionRevoked = true;
        assertEquals(Reason.FORBIDDEN, assertThrows(InvestigationException.class, () -> service().investigate(
                new Transactions(), who(), UUID.randomUUID(), dataset, "text/csv",
                new ByteArrayInputStream(copies.get(1)), db -> false)).reason());
        assertEquals(1, denials.get());
    }

    /** Vérification du jeton impossible (base, clé) : 503, aucun rapport, rien d'audité comme terminé. */
    @Test
    void anUnverifiableTokenFailsClosed() {
        assertEquals(Reason.UNAVAILABLE, assertThrows(InvestigationException.class, () -> service().investigate(
                new Transactions(), who(), UUID.randomUUID(), dataset, "text/csv",
                new ByteArrayInputStream(copies.get(1)), db -> {
                    throw new SQLException("base indisponible", "08006");
                })).reason());
        assertEquals(0, audits.get());
        assertNoFileLeft();
    }

    /** Jeton toujours valable : le rapport est remis et l'enquête auditée. */
    @Test
    void aStillValidTokenDeliversTheReport() {
        var signed = service().investigate(new Transactions(), who(), UUID.randomUUID(), dataset, "text/csv",
                new ByteArrayInputStream(copies.get(1)), db -> true);
        assertEquals("COPY_IDENTIFIED", signed.report().get("conclusion"));
        assertEquals(1, audits.get());
        assertEquals(0, denials.get());
    }

    @Test
    void oneInvestigationAtATimePerInvestigator() {
        var limiter = new InvestigationLimiter(2);
        var service = new InvestigationService(store, audit(), limiter, this::resources, clock);
        try (var busy = limiter.acquire(investigator)) {
            assertRefused(Reason.TOO_MANY_REQUESTS, () -> service.investigate(new Transactions(), who(),
                    UUID.randomUUID(), dataset, "text/csv", new ByteArrayInputStream(copies.get(0))));
        }
        assertDoesNotThrow(() -> service.investigate(new Transactions(), who(), UUID.randomUUID(), dataset,
                "text/csv", new ByteArrayInputStream(copies.get(0))));
    }

    @Test
    void theSpoolRefusesAnExtractAboveTheLimitAndDeletesItsFile() {
        var object = new SegmentedAeadStore.ObjectId(org, dataset, UUID.randomUUID());
        var refused = assertThrows(InvestigationException.class,
                () -> ExtractSpool.write(spoolStore, object, new ByteArrayInputStream(new byte[2048]), 1024));
        assertEquals(Reason.TOO_LARGE, refused.reason());
        var broken = new InputStream() {
            @Override
            public int read() throws IOException {
                throw new IOException("coupure");
            }
        };
        assertEquals(Reason.UNREADABLE_BODY, assertThrows(InvestigationException.class,
                () -> ExtractSpool.write(spoolStore, object, broken, 1024)).reason());
        assertNoFileLeft();
    }

    @Test
    void theSpoolKeepsTheExtractEncryptedAndReadable() throws Exception {
        var object = new SegmentedAeadStore.ObjectId(org, dataset, UUID.randomUUID());
        try (var spool = ExtractSpool.write(spoolStore, object, new ByteArrayInputStream(copies.get(0)), 1 << 20)) {
            byte[] onDisk = Files.readAllBytes(spool.file());
            assertFalse(new String(onDisk, StandardCharsets.ISO_8859_1).contains("id,t"), "chiffré sur disque");
            try (var in = spool.open()) {
                assertArrayEquals(copies.get(0), in.readAllBytes());
            }
            try (var again = spool.open()) {
                assertArrayEquals(copies.get(0), again.readAllBytes(), "relisible plusieurs fois");
            }
            assertEquals(sha256Hex(copies.get(0)), spool.sha256());
            onDisk[onDisk.length - 1] ^= 1;
            Files.write(spool.file(), onDisk);
            try (var altered = spool.open()) {
                assertThrows(SegmentedAeadStore.CorruptedContentException.class, altered::readAllBytes);
            }
        }
        assertNoFileLeft();
    }

    @Test
    void contentTypeMustBeCsv() {
        assertTrue(InvestigationService.isCsv("text/csv"));
        assertTrue(InvestigationService.isCsv("Text/CSV ; charset=UTF-8"));
        assertFalse(InvestigationService.isCsv(null));
        assertFalse(InvestigationService.isCsv("text/plain"));
        assertFalse(InvestigationService.isCsv("multipart/form-data; boundary=x"));
    }

    // ------------------------------------------------------------------------------------ outils

    private SignedReport investigate(byte[] extract) {
        return service().investigate(new Transactions(), who(), UUID.randomUUID(), dataset, "text/csv",
                new ByteArrayInputStream(extract));
    }

    private InvestigationService service() {
        return new InvestigationService(store, audit(), new InvestigationLimiter(), this::resources, clock);
    }

    private InvestigationAudit audit() {
        return (db, who, outcome, target, correlation) -> {
            if (auditFails) {
                throw new SQLException("audit indisponible", "08006");
            }
            assertEquals(dataset, target);
            (outcome == InvestigationAudit.Outcome.COMPLETED ? audits : denials).incrementAndGet();
        };
    }

    private InvestigationResources resources() {
        return new InvestigationResources() {
            @Override
            public MarkingKey markingKey(InvestigationTarget target) throws IOException, GeneralSecurityException {
                return key(target);
            }

            @Override
            public ReportSigner reportSigner(SigningKey key) {
                assertEquals(reportKeyId, key.keyId());
                return new ReportSigner(key.keyId(), reportKeys.getPrivate(), reportKeys.getPublic());
            }

            @Override
            public PublicKey registryPublicKey(String storeAlias) {
                assertEquals("registry-v1", storeAlias);
                return registryKeys.getPublic();
            }

            @Override
            public PublicKey sealPublicKey(String storeAlias) {
                throw new AssertionError("aucun sceau attendu : protections en scheme_version 1");
            }

            @Override
            public SegmentedAeadStore spoolStore() {
                return spoolStore;
            }
        };
    }

    private AccessTokens.Identity who() {
        return new AccessTokens.Identity(investigator, UUID.randomUUID(), clock.instant().plusSeconds(600), org, null,
                "investigations:run");
    }

    private InvestigationTarget target(Instant protectedAt) {
        return new InvestigationTarget(UUID.randomUUID(), org, dataset, UUID.randomUUID(), UUID.randomUUID(), 2, 1, 1, 1,
                5, protectedAt, new byte[32]);
    }

    private MarkingKey key(InvestigationTarget target) throws IOException, GeneralSecurityException {
        return marking.version(1, org, dataset, target.sourceVersionId()).key();
    }

    private TupleTraceEngine engine() {
        return new TupleTraceEngine(ImportConfigParser.toQimSchema(SCHEMA, dataset), CsvFormat.COMMA_DOT,
                CsvLimits.DEFAULT, new MarkingParameters(5));
    }

    /** Entrée COPY_ISSUED signée comme en production (même message que RegistrySigner), ou mal signée. */
    private IssuedCopy issued(UUID copyId, UUID distribution, long sequenceNo, boolean corrected, boolean validSignature)
            throws GeneralSecurityException {
        byte[] entryHash = new byte[32];
        new Random(sequenceNo).nextBytes(entryHash);
        byte[] label = "TupleTrace registry v1".getBytes(StandardCharsets.US_ASCII);
        byte[] message = ByteBuffer.allocate(label.length + 1 + 16 + 8 + 32).put(label).put((byte) 0)
                .putLong(org.getMostSignificantBits()).putLong(org.getLeastSignificantBits())
                .putLong(sequenceNo).put(entryHash).array();
        var signer = Signature.getInstance("Ed25519");
        signer.initSign(validSignature ? registryKeys.getPrivate()
                : KeyPairGenerator.getInstance("Ed25519").generateKeyPair().getPrivate());
        signer.update(message);
        return new IssuedCopy(copyId, distribution, UUID.randomUUID(), UUID.randomUUID(), sequenceNo, entryHash,
                new byte[32], signer.sign(), registryKeyId, "registry-v1", corrected);
    }

    private static List<String> lines(byte[] csv) {
        var all = new String(csv, StandardCharsets.UTF_8).split("\n");
        return new ArrayList<>(List.of(all).subList(1, all.length));
    }

    /** Colonnes inversées, lignes mélangées, seulement {@code keep} lignes. */
    private static byte[] swapColumnsAndShuffle(byte[] csv, int keep, long seed) {
        var rows = lines(csv);
        Collections.shuffle(rows, new Random(seed));
        var out = new StringBuilder("t,id\n");
        for (var row : rows.subList(0, keep)) {
            int comma = row.indexOf(',');
            out.append(row.substring(comma + 1)).append(',').append(row, 0, comma).append('\n');
        }
        return out.toString().getBytes(StandardCharsets.UTF_8);
    }

    private void assertNoFileLeft() {
        try (var files = Files.list(dataDir)) {
            assertEquals(List.of(), files.toList(), "aucun fichier temporaire restant");
        } catch (IOException impossible) {
            fail(impossible);
        }
    }

    private static void assertRefused(Reason reason, org.junit.jupiter.api.function.Executable call) {
        assertEquals(reason, assertThrows(InvestigationException.class, call).reason());
    }

    private static String sha256Hex(byte[] bytes) throws GeneralSecurityException {
        return java.util.HexFormat.of().formatHex(java.security.MessageDigest.getInstance("SHA-256").digest(bytes));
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

    /** Lectures en mémoire, filtrées par organisation comme le dépôt JDBC. */
    private final class Store implements InvestigationStore {
        final List<InvestigationTarget> protections = new ArrayList<>();
        final Map<UUID, List<IssuedCopy>> copies = new java.util.HashMap<>();
        boolean protectionsHidden;
        boolean noReportKey;

        @Override
        public boolean datasetExists(Connection db, UUID organization, UUID id) {
            return org.equals(organization) && dataset.equals(id);
        }

        @Override
        public List<InvestigationTarget> protections(Connection db, UUID organization, UUID id, int limit) {
            assertEquals(InvestigationAnalysis.MAX_PROTECTIONS, limit);
            return protectionsHidden ? List.of() : protections.stream()
                    .sorted((a, b) -> b.protectedAt().compareTo(a.protectedAt())).limit(limit).toList();
        }

        @Override
        public Optional<DatasetSchemaDefinition> schema(Connection db, UUID organization, UUID id, int version) {
            return Optional.of(SCHEMA);
        }

        @Override
        public List<IssuedCopy> issuedCopies(Connection db, UUID organization, UUID id, UUID protectedVersion, int limit) {
            assertEquals(31, limit, "un de plus que le maximum, pour détecter le dépassement");
            return copies.getOrDefault(protectedVersion, List.of());
        }

        @Override
        public Optional<SigningKey> reportKey(Connection db, UUID organization) {
            return noReportKey ? Optional.empty() : Optional.of(new SigningKey(reportKeyId, "report-v1"));
        }

        @Override
        public List<SigningKey> sealKeys(Connection db, UUID organization) {
            return List.of();
        }

        /** Permission retirée pendant le calcul : faux au moment de la remise. */
        boolean permissionRevoked;

        @Override
        public boolean investigationAllowed(Connection db, UUID subject, UUID organization) {
            assertEquals(investigator, subject);
            assertEquals(org, organization);
            return !permissionRevoked;
        }
    }

    /** Transaction sans base : le travail reçoit une connexion nulle (le magasin en mémoire l'ignore). */
    private static final class Transactions implements BusinessTransactions {
        @Override
        public <T> T run(Work<T> work) throws Exception {
            return work.run(null);
        }
    }
}
