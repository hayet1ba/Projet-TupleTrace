package tn.supcom.tupletrace.api.dataset;

import org.junit.jupiter.api.Test;
import tn.supcom.tupletrace.api.dataset.DatasetImportException.Reason;

import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class ImportLimiterTest {

    @Test
    void oneImportPerOrganizationAndABoundedTotal() {
        var limiter = new ImportLimiter(2);
        UUID a = UUID.randomUUID();
        UUID b = UUID.randomUUID();
        var first = limiter.acquire(a);
        assertEquals(Reason.BUSY, assertThrows(DatasetImportException.class, () -> limiter.acquire(a)).reason());
        var second = limiter.acquire(b);
        assertEquals(Reason.CAPACITY,
                assertThrows(DatasetImportException.class, () -> limiter.acquire(UUID.randomUUID())).reason());
        first.close();
        first.close(); // fermer deux fois ne libère pas deux créneaux
        var third = limiter.acquire(a);
        assertEquals(Reason.CAPACITY,
                assertThrows(DatasetImportException.class, () -> limiter.acquire(UUID.randomUUID())).reason());
        second.close();
        third.close();
    }

    @Test
    void aRefusalForCapacityDoesNotBlockTheOrganization() {
        var limiter = new ImportLimiter(1);
        UUID a = UUID.randomUUID();
        UUID b = UUID.randomUUID();
        try (var held = limiter.acquire(a)) {
            assertThrows(DatasetImportException.class, () -> limiter.acquire(b));
        }
        try (var later = limiter.acquire(b)) {
            assertNotNull(later);
        }
    }

    @Test
    void statusCodesMatchTheContract() {
        assertEquals(429, Reason.BUSY.status());
        assertEquals(503, Reason.CAPACITY.status());
        assertEquals(413, Reason.TOO_LARGE.status());
        assertEquals(415, Reason.NOT_MULTIPART.status());
        assertEquals(415, Reason.UNSUPPORTED_PART_TYPE.status());
        assertEquals(422, Reason.CSV_REJECTED.status());
        assertEquals(422, Reason.INVALID_SCHEMA.status());
        assertEquals(400, Reason.PARTS_OUT_OF_ORDER.status());
        assertEquals(400, Reason.INVALID_CONFIG.status());
        assertEquals(503, Reason.UNAVAILABLE.status());
        for (var reason : Reason.values()) {
            assertEquals(reason.status() < 500, reason.clientRejection(), reason.name());
        }
    }
}
