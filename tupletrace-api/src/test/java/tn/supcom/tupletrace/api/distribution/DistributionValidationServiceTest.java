package tn.supcom.tupletrace.api.distribution;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import tn.supcom.tupletrace.api.AuditTrail;
import tn.supcom.tupletrace.api.dataset.BusinessTransactions;
import tn.supcom.tupletrace.api.distribution.DistributionException.Reason;
import tn.supcom.tupletrace.api.distribution.ValidationFailure.Code;
import tn.supcom.tupletrace.domain.dataset.AttributeRole;
import tn.supcom.tupletrace.domain.dataset.DataType;
import tn.supcom.tupletrace.domain.dataset.DatasetAttribute;
import tn.supcom.tupletrace.domain.dataset.DatasetSchemaDefinition;
import tn.supcom.tupletrace.domain.distribution.DistributionState;
import tn.supcom.tupletrace.domain.distribution.NewCopy;
import tn.supcom.tupletrace.domain.distribution.RegistryEntry;
import tn.supcom.tupletrace.domain.distribution.ValidationSource;
import tn.supcom.tupletrace.domain.distribution.jdbc.ValidationRepository.SigningKey;
import tn.supcom.tupletrace.qim.engine.MarkingKey;
import tn.supcom.tupletrace.qim.engine.MarkingRefusedException;
import tn.supcom.tupletrace.security.AccessTokens;
import tn.supcom.tupletrace.security.TotpFactor;

import java.math.BigDecimal;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

/** Règles de la validation et de la révocation, sans base ni WildFly : ordre, échecs, fichiers. */
class DistributionValidationServiceTest {
    @TempDir Path dataDir;

    private final UUID org = UUID.randomUUID();
    private final UUID owner = UUID.randomUUID();
    private final UUID manager = UUID.randomUUID();
    private final UUID distribution = UUID.randomUUID();
    private final UUID correlation = UUID.randomUUID();
    private final UUID keyId = UUID.randomUUID();
    private final List<UUID> recipients = List.of(UUID.randomUUID(), UUID.randomUUID());
    private final List<String> log = new ArrayList<>();
    private final MutableClock clock = new MutableClock(Instant.parse("2026-12-02T10:00:00Z"));
    private final ValidationTracker tracker = new ValidationTracker();
    private final Memory store = new Memory();
    private final Transactions transactions = new Transactions();
    private final KeyPair registryKeys;
    private Generator generator = this::writeCopies;
    private final DistributionValidationService service;

    DistributionValidationServiceTest() throws Exception {
        registryKeys = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        service = new DistributionValidationService(store, tracker, () -> new ValidationResources() {
            @Override
            public MarkingKey markingKey(ValidationSource source) {
                log.add("marking v" + source.markingKeyVersion());
                return MarkingKey.generate();
            }

            @Override
            public RegistrySigner signer(SigningKey key) {
                log.add("signer");
                return new RegistrySigner(key.keyId(), registryKeys.getPrivate(), registryKeys.getPublic());
            }

            @Override
            public CopyGenerator generator() {
                return (source, schema, key, deadline, c, files) -> generator.generate(source, deadline, files);
            }

            @Override
            public Duration timeout() {
                return Duration.ofMinutes(30);
            }
        }, clock);
    }

    @FunctionalInterface
    private interface Generator {
        List<CopyGenerator.Generated> generate(ValidationSource source, Instant deadline, List<Path> files)
                throws java.io.IOException;
    }

    private static final class MutableClock extends Clock {
        private Instant now;

        MutableClock(Instant now) {
            this.now = now;
        }

        void advance(Duration duration) {
            now = now.plus(duration);
        }

        @Override
        public Instant instant() {
            return now;
        }

        @Override
        public java.time.ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(java.time.ZoneId zone) {
            return this;
        }
    }

    private List<CopyGenerator.Generated> writeCopies(ValidationSource source, Instant deadline, List<Path> files)
            throws java.io.IOException {
        log.add("generate");
        var result = new ArrayList<CopyGenerator.Generated>();
        for (UUID recipient : source.recipientIds()) {
            String ref = UUID.randomUUID() + ".ttseg";
            Path file = Files.writeString(dataDir.resolve(ref), "chiffré");
            files.add(file);
            result.add(new CopyGenerator.Generated(new NewCopy(UUID.randomUUID(), org, distribution, recipient,
                    source.datasetId(), source.protectedVersionId(), 10, new byte[32], ref, 1, 1, 1, 3), file));
        }
        return result;
    }

    private AccessTokens.Identity validator(UUID subject, Instant mfa) {
        return new AccessTokens.Identity(subject, UUID.randomUUID(), clock.instant().plusSeconds(600), org,
                mfa == null ? null : new TotpFactor.Proof(UUID.randomUUID(), mfa, false), "distributions:validate");
    }

    private AccessTokens.Identity owner() {
        return validator(owner, clock.instant().minusSeconds(30));
    }

    /** Faux stockage : journal « n:opération », n étant le numéro de la transaction. */
    private final class Memory implements ValidationStore {
        DistributionState state = DistributionState.PENDING;
        boolean protection = true;
        boolean present = true;
        String failCopyInsert;
        String failRevocation;
        final Map<Long, byte[]> signatures = new HashMap<>();
        final List<RegistryEntry> entries = new ArrayList<>();
        long sequence;

        private void op(String what) {
            log.add(transactions.number + ":" + what);
        }

        @Override
        public Optional<ValidationSource> source(Connection db, UUID organization, UUID id) {
            op("source");
            if (!present || !organization.equals(org)) {
                return Optional.empty();
            }
            return Optional.of(new ValidationSource(distribution, org, UUID.randomUUID(), state, manager,
                    UUID.randomUUID(), UUID.randomUUID() + ".ttseg", 1, 1, new byte[32], 10, 1, protection,
                    UUID.randomUUID(), 1, 3, 5, recipients));
        }

        @Override
        public Optional<DatasetSchemaDefinition> schema(Connection db, UUID organization, UUID dataset, int version) {
            op("schema");
            return Optional.of(new DatasetSchemaDefinition(1, List.of(
                    new DatasetAttribute(1, "id", DataType.INTEGER, null, null, AttributeRole.CLE, BigDecimal.ZERO, null),
                    new DatasetAttribute(2, "t", DataType.DECIMAL, 5, 2, AttributeRole.ELIGIBLE,
                            new BigDecimal("0.05"), new BigDecimal("0.01")))));
        }

        @Override
        public Optional<SigningKey> registryKey(Connection db, UUID organization) {
            op("key");
            return Optional.of(new SigningKey(keyId, "registry-test"));
        }

        @Override
        public void insertCopy(Connection db, NewCopy copy) throws SQLException {
            op("copy");
            if (failCopyInsert != null) {
                throw new SQLException("refus (test)", failCopyInsert);
            }
        }

        @Override
        public RegistryEntry appendCopy(Connection db, UUID organization, UUID copy, UUID actor) {
            op("registry");
            var entry = new RegistryEntry(organization, ++sequence, new byte[32]);
            entries.add(entry);
            return entry;
        }

        @Override
        public RegistryEntry appendRevocation(Connection db, UUID organization, UUID id, UUID actor) throws SQLException {
            op("registry revocation");
            if (failRevocation != null) {
                throw new SQLException("refus (test)", failRevocation);
            }
            var entry = new RegistryEntry(organization, ++sequence, new byte[32]);
            entries.add(entry);
            return entry;
        }

        @Override
        public void insertSignature(Connection db, RegistryEntry entry, UUID key, byte[] signature) {
            op("signature");
            assertEquals(keyId, key);
            signatures.put(entry.sequenceNo(), signature);
        }

        @Override
        public boolean markValidated(Connection db, UUID organization, UUID id, UUID validator) {
            op("VALIDATED");
            return state == DistributionState.PENDING;
        }

        @Override
        public boolean markFailed(Connection db, UUID organization, UUID id, String failureCode) {
            op("FAILED " + failureCode);
            return true;
        }

        @Override
        public boolean markRevoked(Connection db, UUID organization, UUID id, UUID actor) {
            op("REVOKED");
            return state == DistributionState.VALIDATED;
        }

        @Override
        public void audit(Connection db, AccessTokens.Identity who, AuditTrail.Event event, UUID target, UUID corr) {
            op("audit " + event);
        }
    }

    private final class Transactions implements BusinessTransactions {
        int number;
        boolean unknownOutcome;

        @Override
        public <T> T run(Work<T> work) throws Exception {
            number++;
            T result;
            try {
                result = work.run(null);
            } catch (Exception failure) {
                log.add("rollback " + number);
                throw failure;
            }
            if (unknownOutcome) {
                throw new OutcomeUnknownException(new IllegalStateException("heuristique (test)"));
            }
            log.add("commit " + number);
            return result;
        }
    }

    private Reason refused(Runnable action) {
        return assertThrows(DistributionException.class, action::run).reason();
    }

    private long copyFiles() throws Exception {
        try (var files = Files.list(dataDir)) {
            return files.count();
        }
    }

    // -------------------------------------------------------------------------------------- démarrage

    @Test
    void aRecentMfaIsRequiredBeforeAnything() {
        assertEquals(Reason.FORBIDDEN, refused(() -> service.start(transactions, validator(owner, null), correlation,
                distribution)));
        assertEquals(Reason.FORBIDDEN, refused(() -> service.start(transactions, validator(owner,
                clock.instant().minusSeconds(301)), correlation, distribution)));
        assertTrue(log.isEmpty());
    }

    @Test
    void startRefusalsLeaveNothingRunning() {
        store.present = false;
        assertEquals(Reason.NOT_FOUND, refused(() -> service.start(transactions, owner(), correlation, distribution)));
        store.present = true;
        store.state = DistributionState.VALIDATED;
        assertEquals(Reason.CONFLICT, refused(() -> service.start(transactions, owner(), correlation, distribution)));
        store.state = DistributionState.PENDING;
        store.protection = false;
        assertEquals(Reason.UNAVAILABLE, refused(() -> service.start(transactions, owner(), correlation, distribution)));
        assertFalse(tracker.isRunning(distribution));
        assertTrue(log.stream().noneMatch(line -> line.contains("audit")));
    }

    @Test
    void thePreparerCannotValidateAndTheRefusalIsAuditedSeparately() {
        var preparer = validator(manager, clock.instant().minusSeconds(10));
        assertEquals(Reason.FORBIDDEN, refused(() -> service.start(transactions, preparer, correlation, distribution)));
        assertEquals(List.of("1:source", "commit 1", "2:audit ACCESS_DENIED", "commit 2"), log);
        assertFalse(tracker.isRunning(distribution));
    }

    @Test
    void oneValidationPerDistributionAndALimitPerOrganization() {
        service.start(transactions, owner(), correlation, distribution);
        assertTrue(tracker.isRunning(distribution));
        assertEquals(Reason.CONFLICT, refused(() -> service.start(transactions, owner(), correlation, distribution)));
        assertEquals(ValidationTracker.Start.LIMIT_REACHED, tracker.tryStart(org, UUID.randomUUID(), UUID.randomUUID()));
        assertEquals(ValidationTracker.Start.STARTED, tracker.tryStart(UUID.randomUUID(), UUID.randomUUID(), UUID.randomUUID()));
        assertEquals(ValidationTracker.Start.LIMIT_REACHED, tracker.tryStart(UUID.randomUUID(), UUID.randomUUID(), UUID.randomUUID()),
                "deux au total");
    }

    // -------------------------------------------------------------------------------------- travail asynchrone

    @Test
    void aSuccessfulValidationWritesCopiesRegistrySignaturesStateThenAuditInOneTransaction() throws Exception {
        var accepted = service.start(transactions, owner(), correlation, distribution);
        log.clear();
        assertEquals(Optional.empty(), service.run(transactions, accepted));
        assertEquals(List.of("2:key", "commit 2", "signer", "marking v3", "generate",
                "3:copy", "3:copy", "3:registry", "3:signature", "3:registry", "3:signature",
                "3:VALIDATED", "3:audit DISTRIBUTION_VALIDATED", "commit 3"), log);
        for (var entry : store.entries) {
            assertTrue(RegistrySigner.verify(registryKeys.getPublic(), entry, store.signatures.get(entry.sequenceNo())));
        }
        assertEquals(2, copyFiles(), "les copies validées restent");
        assertEquals(new ValidationTracker.Status(false, null), tracker.status(distribution));
    }

    @Test
    void aDeterministicEngineRefusalFailsTheDistributionAndDeletesTheFiles() throws Exception {
        var accepted = service.start(transactions, owner(), correlation, distribution);
        generator = (source, deadline, files) -> {
            writeCopies(source, deadline, files);
            throw new MarkingRefusedException(MarkingRefusedException.Code.PRECISION_EXCEEDED, 2);
        };
        log.clear();
        assertEquals(Optional.of(Code.TOLERANCE_EXCEEDED), service.run(transactions, accepted));
        assertTrue(log.containsAll(List.of("3:FAILED TOLERANCE_EXCEEDED", "3:audit DISTRIBUTION_FAILED", "commit 3")));
        assertEquals(0, copyFiles());
        assertEquals(new ValidationTracker.Status(false, "TOLERANCE_EXCEEDED"), tracker.status(distribution));
    }

    @Test
    void integrityErrorsKeepTheDistributionPendingWithoutAudit() throws Exception {
        for (var code : List.of(MarkingRefusedException.Code.SOURCE_NOT_PROTECTED, MarkingRefusedException.Code.SOURCE_CHANGED)) {
            var accepted = service.start(transactions, owner(), correlation, distribution);
            generator = (source, deadline, files) -> {
                writeCopies(source, deadline, files);
                throw new MarkingRefusedException(code, 0);
            };
            log.clear();
            assertEquals(Optional.of(Code.INTEGRITY), service.run(transactions, accepted));
            assertTrue(log.stream().noneMatch(line -> line.contains("FAILED") || line.contains("audit")));
            assertEquals(0, copyFiles());
            assertEquals("INTEGRITY", tracker.status(distribution).lastFailure());
        }
    }

    @Test
    void aDatabaseRefusalOfTheFinalTransactionKeepsItPendingAsRefused() throws Exception {
        var accepted = service.start(transactions, owner(), correlation, distribution);
        store.failCopyInsert = "23514";
        log.clear();
        assertEquals(Optional.of(Code.REFUSED), service.run(transactions, accepted));
        assertTrue(log.contains("rollback 3"));
        assertTrue(log.stream().noneMatch(line -> line.contains("FAILED") || line.contains("audit")));
        assertEquals(0, copyFiles());

        accepted = service.start(transactions, owner(), correlation, distribution);
        store.failCopyInsert = "08006";
        assertEquals(Optional.of(Code.UNAVAILABLE), service.run(transactions, accepted));
    }

    @Test
    void theTimeLimitStopsTheGenerationButNeverTheFinalTransaction() throws Exception {
        var accepted = service.start(transactions, owner(), correlation, distribution);
        generator = (source, deadline, files) -> {
            var copies = writeCopies(source, deadline, files);
            clock.advance(Duration.ofMinutes(31));
            return copies;
        };
        log.clear();
        assertEquals(Optional.of(Code.TIMEOUT), service.run(transactions, accepted));
        assertTrue(log.stream().noneMatch(line -> line.startsWith("3:")), "pas de transaction finale");
        assertEquals(0, copyFiles());
    }

    @Test
    void anUnknownOutcomeKeepsTheFiles() throws Exception {
        var accepted = service.start(transactions, owner(), correlation, distribution);
        transactions.unknownOutcome = false;
        generator = (source, deadline, files) -> {
            var copies = writeCopies(source, deadline, files);
            transactions.unknownOutcome = true;
            return copies;
        };
        assertEquals(Optional.of(Code.OUTCOME_UNKNOWN), service.run(transactions, accepted));
        assertEquals(2, copyFiles());
        assertFalse(tracker.isRunning(distribution));
    }

    // -------------------------------------------------------------------------------------- révocation

    @Test
    void revocationSignsTheEntryThenRevokesThenAudits() throws Exception {
        store.state = DistributionState.VALIDATED;
        service.revoke(transactions, owner(), correlation, distribution);
        assertEquals(List.of("1:source", "1:key", "commit 1", "signer", "2:registry revocation", "2:signature",
                "2:REVOKED", "2:audit DISTRIBUTION_REVOKED", "commit 2"), log);
        var entry = store.entries.getFirst();
        assertTrue(RegistrySigner.verify(registryKeys.getPublic(), entry, store.signatures.get(entry.sequenceNo())));
    }

    @Test
    void revocationRefusals() {
        assertEquals(Reason.CONFLICT, refused(() -> service.revoke(transactions, owner(), correlation, distribution)),
                "encore PENDING");
        store.state = DistributionState.VALIDATED;
        assertEquals(Reason.FORBIDDEN, refused(() -> service.revoke(transactions, validator(owner, null), correlation,
                distribution)));
        store.failRevocation = "42501";
        assertEquals(Reason.FORBIDDEN, refused(() -> service.revoke(transactions, owner(), correlation, distribution)));
        store.failRevocation = "23514";
        assertEquals(Reason.CONFLICT, refused(() -> service.revoke(transactions, owner(), correlation, distribution)));
        store.present = false;
        store.failRevocation = null;
        assertEquals(Reason.NOT_FOUND, refused(() -> service.revoke(transactions, owner(), correlation, distribution)));
        assertTrue(log.stream().noneMatch(line -> line.contains("audit")));
    }

    @Test
    void aBrokenDiagnosticAfterCommitCannotDeleteValidatedCopies() throws Exception {
        var accepted = service.start(transactions, owner(), correlation, distribution);
        var logger = java.util.logging.Logger.getLogger(DistributionValidationService.class.getName());
        var broken = new java.util.logging.Handler() {
            boolean called;
            @Override public void publish(java.util.logging.LogRecord record) {
                if (record.getLevel() == java.util.logging.Level.INFO) {
                    called = true;
                    throw new IllegalStateException("unavailable logging sink");
                }
            }
            @Override public void flush() {}
            @Override public void close() {}
        };
        logger.addHandler(broken);
        try {
            assertEquals(Optional.empty(), service.run(transactions, accepted));
            assertTrue(broken.called);
            assertEquals(2, copyFiles());
            assertFalse(tracker.isRunning(distribution));
        } finally {
            logger.removeHandler(broken);
        }
    }

    @Test
    void dispatchFailurePreventsLateWorkAndPreservesTheRetry() {
        var old = service.start(transactions, owner(), correlation, distribution);
        tracker.dispatchFailed(distribution, old.attempt());
        var retry = service.start(transactions, owner(), correlation, distribution);
        log.clear();
        assertEquals(Optional.of(Code.UNAVAILABLE), service.run(transactions, old));
        assertTrue(log.isEmpty());
        assertTrue(tracker.isRunning(distribution));
        assertEquals(Optional.empty(), service.run(transactions, retry));
        assertFalse(tracker.isRunning(distribution));
    }

    @Test
    void interruptionBeforePublicationCleansFilesAndReleasesTheSlot() throws Exception {
        var accepted = service.start(transactions, owner(), correlation, distribution);
        var original = generator;
        generator = (source, deadline, files) -> {
            var generated = original.generate(source, deadline, files);
            Thread.currentThread().interrupt();
            return generated;
        };
        try {
            assertEquals(Optional.of(Code.UNAVAILABLE), service.run(transactions, accepted));
            assertTrue(Thread.currentThread().isInterrupted());
        } finally {
            Thread.interrupted();
        }
        assertEquals(0, copyFiles());
        assertFalse(tracker.isRunning(distribution));
        assertTrue(store.entries.isEmpty());
    }
}
