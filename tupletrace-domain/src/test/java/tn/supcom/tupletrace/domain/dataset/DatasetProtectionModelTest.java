package tn.supcom.tupletrace.domain.dataset;

import org.junit.jupiter.api.Test;

import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class DatasetProtectionModelTest {
    private static final Sha256Digest DIGEST = Sha256Digest.of(new byte[32]);

    private static NewDatasetProtection protection(UUID source, UUID target, int scheme, int key, int gamma, String report) {
        return new NewDatasetProtection(UUID.randomUUID(), UUID.randomUUID(), UUID.randomUUID(), source, target,
                scheme, key, gamma, DIGEST, report, UUID.randomUUID());
    }

    @Test
    void followsTheV12Checks() {
        UUID a = UUID.randomUUID();
        UUID b = UUID.randomUUID();
        assertDoesNotThrow(() -> protection(a, b, 1, 1, 2, "{}"));
        assertDoesNotThrow(() -> protection(a, b, 1, 7, 20, "{}"));
        assertThrows(IllegalArgumentException.class, () -> protection(a, a, 1, 1, 5, "{}"), "source = cible");
        assertThrows(IllegalArgumentException.class, () -> protection(a, b, 0, 1, 5, "{}"));
        assertThrows(IllegalArgumentException.class, () -> protection(a, b, 1, 0, 5, "{}"));
        assertThrows(IllegalArgumentException.class, () -> protection(a, b, 1, 1, 1, "{}"));
        assertThrows(IllegalArgumentException.class, () -> protection(a, b, 1, 1, 21, "{}"));
        assertThrows(IllegalArgumentException.class,
                () -> protection(a, b, 1, 1, 5, "\"" + "é".repeat(NewDatasetProtection.MAX_REPORT_BYTES / 2) + "\""),
                "64 Kio comptés en octets UTF-8");
        assertThrows(NullPointerException.class, () -> protection(a, b, 1, 1, 5, null));
    }
}
