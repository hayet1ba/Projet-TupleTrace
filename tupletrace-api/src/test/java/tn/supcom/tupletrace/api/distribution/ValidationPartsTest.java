package tn.supcom.tupletrace.api.distribution;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import tn.supcom.tupletrace.domain.distribution.RegistryEntry;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.security.KeyPairGenerator;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

/** Signataire du registre, délai de validation, suivi en mémoire et nettoyage des fichiers orphelins. */
class ValidationPartsTest {
    private final UUID attempt = UUID.randomUUID();
    @TempDir Path directory;

    @Test
    void theSignedMessageFollowsTheDocumentedLayout() throws Exception {
        var org = UUID.randomUUID();
        var hash = new byte[32];
        Arrays.fill(hash, (byte) 7);
        var entry = new RegistryEntry(org, 42, hash);
        var expected = ByteBuffer.allocate(22 + 1 + 16 + 8 + 32)
                .put("TupleTrace registry v1".getBytes(StandardCharsets.US_ASCII)).put((byte) 0)
                .putLong(org.getMostSignificantBits()).putLong(org.getLeastSignificantBits())
                .putLong(42).put(hash).array();
        assertArrayEquals(expected, RegistrySigner.message(entry));

        var keys = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        var signer = new RegistrySigner(UUID.randomUUID(), keys.getPrivate(), keys.getPublic());
        byte[] signature = signer.sign(entry);
        assertEquals(64, signature.length);
        assertTrue(RegistrySigner.verify(keys.getPublic(), entry, signature));
        assertFalse(RegistrySigner.verify(keys.getPublic(), new RegistryEntry(org, 43, hash), signature));
        assertFalse(signer.toString().contains(Arrays.toString(keys.getPrivate().getEncoded())));

        var other = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        var mismatched = new RegistrySigner(UUID.randomUUID(), keys.getPrivate(), other.getPublic());
        assertThrows(java.security.GeneralSecurityException.class, () -> mismatched.sign(entry),
                "une signature non vérifiable par le certificat n'est jamais rendue");
    }

    @Test
    void theTimeLimitIsConfigurable() {
        assertEquals(30, ValidationEnvironment.timeoutMinutes(null));
        assertEquals(30, ValidationEnvironment.timeoutMinutes(" "));
        assertEquals(5, ValidationEnvironment.timeoutMinutes("5"));
        assertEquals(1440, ValidationEnvironment.timeoutMinutes("1440"));
        for (var invalid : new String[] {"0", "-1", "1441", "abc", "1.5"}) {
            assertThrows(DistributionException.class, () -> ValidationEnvironment.timeoutMinutes(invalid), invalid);
        }
        var missing = assertThrows(DistributionException.class, () -> ValidationEnvironment.build(Map.<String, String>of()::get));
        assertEquals(DistributionException.Reason.UNAVAILABLE, missing.reason());
    }

    @Test
    void theTrackerExposesTheLastFailureAndReleasesItsSlots() {
        var tracker = new ValidationTracker();
        var org = UUID.randomUUID();
        var distribution = UUID.randomUUID();
        assertEquals(ValidationTracker.Start.STARTED, tracker.tryStart(org, distribution, attempt));
        assertEquals(new ValidationTracker.Status(true, null), tracker.status(distribution));
        tracker.finish(distribution, attempt, Optional.of(ValidationFailure.Code.REFUSED));
        assertEquals(new ValidationTracker.Status(false, "REFUSED"), tracker.status(distribution));
        assertEquals(ValidationTracker.Start.STARTED, tracker.tryStart(org, distribution, attempt), "créneau libéré");
        assertEquals(new ValidationTracker.Status(true, null), tracker.status(distribution), "nouvelle tentative");
        tracker.finish(distribution, attempt, Optional.empty());
        assertEquals(new ValidationTracker.Status(false, null), tracker.status(distribution));
        tracker.finish(distribution, attempt, Optional.of(ValidationFailure.Code.TIMEOUT));
        assertEquals(new ValidationTracker.Status(false, null), tracker.status(distribution), "sans effet hors exécution");
    }

    @Test
    void onlyOldTemporaryFilesAreRemovedAtStartup() throws Exception {
        var now = Instant.parse("2026-12-02T12:00:00Z");
        Path old = Files.writeString(directory.resolve(".import-" + UUID.randomUUID() + ".tmp"), "x");
        Path recent = Files.writeString(directory.resolve(".import-" + UUID.randomUUID() + ".tmp"), "x");
        Path copy = Files.writeString(directory.resolve(UUID.randomUUID() + ".ttseg"), "x");
        Path other = Files.writeString(directory.resolve("notes.tmp"), "x");
        Path unrelated = Files.writeString(directory.resolve(".import-not-a-uuid.tmp"), "keep");
        Files.setLastModifiedTime(unrelated, FileTime.from(now.minus(Duration.ofDays(1))));
        Files.setLastModifiedTime(old, FileTime.from(now.minus(Duration.ofMinutes(16))));
        Files.setLastModifiedTime(recent, FileTime.from(now.minus(Duration.ofMinutes(14))));
        for (Path untouched : new Path[] {copy, other}) {
            Files.setLastModifiedTime(untouched, FileTime.from(now.minus(Duration.ofDays(2))));
        }
        assertEquals(1, OrphanCleanup.clean(directory, now));
        assertFalse(Files.exists(old));
        assertTrue(Files.exists(recent));
        assertTrue(Files.exists(copy), "un fichier définitif n'est jamais touché");
        assertTrue(Files.exists(other));
        assertTrue(Files.exists(unrelated));
        assertEquals(0, OrphanCleanup.clean(directory.resolve("absent"), now));
    }

    @Test
    void theCancelScopeMustMatchTheRole() {
        assertTrue(DistributionResource.scopeMatchesRole("distributions:prepare", true, false));
        assertTrue(DistributionResource.scopeMatchesRole("distributions:validate", false, true));
        assertFalse(DistributionResource.scopeMatchesRole("distributions:validate", true, false));
        assertFalse(DistributionResource.scopeMatchesRole("distributions:prepare", false, true));
        assertFalse(DistributionResource.scopeMatchesRole("copies:download", true, true));
    }

    /** Horloge que le test avance à la main. */
    private static final class ManualClock extends java.time.Clock {
        private Instant now = Instant.parse("2026-12-06T10:00:00Z");

        void advance(Duration duration) {
            now = now.plus(duration);
        }

        @Override
        public java.time.ZoneId getZone() {
            return java.time.ZoneOffset.UTC;
        }

        @Override
        public java.time.Clock withZone(java.time.ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return now;
        }
    }

    /**
     * L'appel asynchrone a été refusé (WFLYEJB0364) : le travail ne démarre jamais. Après le délai de grâce, le
     * créneau est rendu, la distribution n'est plus « en cours » et peut être revalidée ; sans ce garde-fou,
     * deux échecs bloqueraient toutes les validations du serveur jusqu'au redémarrage.
     */
    @Test
    void anAcceptedValidationThatNeverStartsReleasesItsSlot() {
        var clock = new ManualClock();
        var tracker = new ValidationTracker(clock);
        UUID orgA = UUID.randomUUID();
        UUID orgB = UUID.randomUUID();
        UUID lost = UUID.randomUUID();
        UUID other = UUID.randomUUID();
        assertEquals(ValidationTracker.Start.STARTED, tracker.tryStart(orgA, lost, attempt));
        assertEquals(ValidationTracker.Start.STARTED, tracker.tryStart(orgB, other, attempt));
        assertEquals(ValidationTracker.Start.LIMIT_REACHED, tracker.tryStart(UUID.randomUUID(), UUID.randomUUID(), attempt),
                "deux validations au total");

        clock.advance(ValidationTracker.START_GRACE.minusSeconds(1));
        assertTrue(tracker.isRunning(lost), "dans le délai : peut encore démarrer");

        clock.advance(Duration.ofSeconds(2));
        assertFalse(tracker.isRunning(lost));
        assertEquals(new ValidationTracker.Status(false, "UNAVAILABLE"), tracker.status(lost));
        assertEquals(ValidationTracker.Start.STARTED, tracker.tryStart(orgA, lost, UUID.randomUUID()), "revalidable");
    }

    /** Une validation démarrée n'est jamais abandonnée par le garde-fou, même longue : seul finish la termine. */
    @Test
    void aStartedValidationIsNeverAbandoned() {
        var clock = new ManualClock();
        var tracker = new ValidationTracker(clock);
        UUID org = UUID.randomUUID();
        UUID distribution = UUID.randomUUID();
        assertEquals(ValidationTracker.Start.STARTED, tracker.tryStart(org, distribution, attempt));
        assertTrue(tracker.started(distribution, attempt));
        clock.advance(Duration.ofHours(6));
        assertTrue(tracker.isRunning(distribution));
        assertEquals(ValidationTracker.Start.DISTRIBUTION_BUSY, tracker.tryStart(org, distribution, attempt));
        tracker.finish(distribution, attempt, Optional.empty());
        assertEquals(new ValidationTracker.Status(false, null), tracker.status(distribution));
        assertFalse(tracker.started(UUID.randomUUID(), attempt));     // sans effet pour une validation inconnue
    }

    @Test
    void lateWorkerCannotClaimOrReleaseANewerAttempt() {
        var clock = new ManualClock();
        var tracker = new ValidationTracker(clock);
        UUID org = UUID.randomUUID(), distribution = UUID.randomUUID(), next = UUID.randomUUID();
        assertEquals(ValidationTracker.Start.STARTED, tracker.tryStart(org, distribution, attempt));
        clock.advance(ValidationTracker.START_GRACE.plusMillis(1));
        assertFalse(tracker.started(distribution, attempt));
        assertEquals(ValidationTracker.Start.STARTED, tracker.tryStart(org, distribution, next));
        assertFalse(tracker.started(distribution, attempt));
        tracker.finish(distribution, attempt, Optional.empty());
        tracker.dispatchFailed(distribution, attempt);
        assertTrue(tracker.started(distribution, next));
        tracker.dispatchFailed(distribution, next);
        assertTrue(tracker.isRunning(distribution));
        tracker.finish(distribution, next, Optional.empty());
        assertFalse(tracker.isRunning(distribution));
    }

    @Test
    void onlyOneWorkerCanClaimAnAttempt() throws Exception {
        var tracker = new ValidationTracker();
        UUID org = UUID.randomUUID(), distribution = UUID.randomUUID();
        assertEquals(ValidationTracker.Start.STARTED, tracker.tryStart(org, distribution, attempt));
        var start = new java.util.concurrent.CyclicBarrier(2);
        java.util.concurrent.Callable<Boolean> claim = () -> {
            start.await(5, java.util.concurrent.TimeUnit.SECONDS);
            return tracker.started(distribution, attempt);
        };
        try (var pool = java.util.concurrent.Executors.newFixedThreadPool(2)) {
            var one = pool.submit(claim);
            var two = pool.submit(claim);
            assertNotEquals(one.get(), two.get());
        }
        assertTrue(tracker.isRunning(distribution));
    }
}
