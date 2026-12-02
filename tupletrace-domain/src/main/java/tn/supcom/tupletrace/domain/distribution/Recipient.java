package tn.supcom.tupletrace.domain.distribution;

import java.time.Instant;
import java.util.Objects;
import java.util.UUID;

/**
 * Profil de destinataire (tt.recipient, V14) : un compte DESTINATAIRE de l'organisation, avec sa
 * finalité et la fin de sa validité. L'adresse du compte est jointe pour l'affichage.
 */
public record Recipient(UUID id, UUID organizationId, UUID userId, String email, String purpose,
                        Instant validUntil, RecipientStatus status, Instant createdAt) {
    public Recipient {
        Objects.requireNonNull(id, "id");
        Objects.requireNonNull(organizationId, "organisation");
        Objects.requireNonNull(userId, "compte");
        Objects.requireNonNull(email, "adresse");
        Objects.requireNonNull(purpose, "finalité");
        Objects.requireNonNull(validUntil, "validité");
        Objects.requireNonNull(status, "statut");
        Objects.requireNonNull(createdAt, "date");
    }
}
