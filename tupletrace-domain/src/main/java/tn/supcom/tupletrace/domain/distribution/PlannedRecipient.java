package tn.supcom.tupletrace.domain.distribution;

import java.util.Objects;
import java.util.UUID;

/** Un destinataire prévu dans une distribution, avec son quota de téléchargements (tt.distribution_recipient). */
public record PlannedRecipient(UUID recipientId, UUID userId, String email, int quota) {
    public PlannedRecipient {
        Objects.requireNonNull(recipientId, "destinataire");
        Objects.requireNonNull(userId, "compte");
        Objects.requireNonNull(email, "adresse");
    }
}
