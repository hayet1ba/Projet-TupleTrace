package tn.supcom.tupletrace.domain.distribution;

import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class DistributionModelTest {

    @Test
    void aPurposeFollowsTheV14Check() {
        assertEquals("Étude", NewRecipient.requireValidPurpose("Étude"));
        assertEquals("x".repeat(500), NewRecipient.requireValidPurpose("x".repeat(500)));
        for (var invalid : new String[] {"", "   ", "x".repeat(501), "fin\u0007alité", "ligne\nsuivante"}) {
            assertThrows(IllegalArgumentException.class, () -> NewRecipient.requireValidPurpose(invalid), invalid);
        }
        assertThrows(NullPointerException.class, () -> new NewRecipient(UUID.randomUUID(), UUID.randomUUID(),
                UUID.randomUUID(), "x", null, UUID.randomUUID()));
    }

    private static NewDistribution distribution(List<NewDistribution.Plan> plans) {
        return new NewDistribution(UUID.randomUUID(), UUID.randomUUID(), UUID.randomUUID(), UUID.randomUUID(),
                UUID.randomUUID(), plans);
    }

    @Test
    void aDistributionHasOneToThirtyDistinctRecipientsWithQuotasFromOneToTen() {
        var plans = new ArrayList<NewDistribution.Plan>();
        for (int i = 0; i < 30; i++) {
            plans.add(new NewDistribution.Plan(UUID.randomUUID(), 1 + i % 10));
        }
        assertEquals(30, distribution(plans).recipients().size());
        plans.add(new NewDistribution.Plan(UUID.randomUUID(), 1));
        assertThrows(IllegalArgumentException.class, () -> distribution(plans));
        assertThrows(IllegalArgumentException.class, () -> distribution(List.of()));
        UUID twice = UUID.randomUUID();
        assertThrows(IllegalArgumentException.class, () -> distribution(List.of(
                new NewDistribution.Plan(twice, 1), new NewDistribution.Plan(twice, 2))));
        assertThrows(IllegalArgumentException.class, () -> new NewDistribution.Plan(UUID.randomUUID(), 0));
        assertThrows(IllegalArgumentException.class, () -> new NewDistribution.Plan(UUID.randomUUID(), 11));
    }

    @Test
    void aReadDistributionAlwaysHasItsPreparer() {
        assertThrows(NullPointerException.class, () -> new Distribution(UUID.randomUUID(), UUID.randomUUID(),
                UUID.randomUUID(), "jeu.csv", DistributionState.PENDING, null, null, Instant.EPOCH, null, null, null, 0));
        assertThrows(IllegalArgumentException.class, () -> new Distribution(UUID.randomUUID(), UUID.randomUUID(),
                UUID.randomUUID(), "jeu.csv", DistributionState.PENDING, null, UUID.randomUUID(), Instant.EPOCH,
                null, null, null, -1));
    }
}
