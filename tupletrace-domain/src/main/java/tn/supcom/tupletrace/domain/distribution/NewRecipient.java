package tn.supcom.tupletrace.domain.distribution;

import java.time.Instant;
import java.util.Objects;
import java.util.UUID;

/**
 * Profil de destinataire à créer. Mêmes règles que le CHECK de V14 pour la finalité ; la base
 * vérifie en plus le compte (actif, rôle DESTINATAIRE, même organisation) et la validité future.
 */
public record NewRecipient(UUID id, UUID organizationId, UUID userId, String purpose, Instant validUntil,
                           UUID createdBy) {
    public static final int MAX_PURPOSE_LENGTH = 500;

    public NewRecipient {
        Objects.requireNonNull(id, "id");
        Objects.requireNonNull(organizationId, "organisation");
        Objects.requireNonNull(userId, "compte");
        Objects.requireNonNull(validUntil, "validité");
        Objects.requireNonNull(createdBy, "auteur");
        requireValidPurpose(purpose);
    }

    /** 1 à 500 caractères, dont au moins un utile, aucun caractère de contrôle (CHECK de V14). */
    public static String requireValidPurpose(String purpose) {
        Objects.requireNonNull(purpose, "finalité");
        if (purpose.strip().isEmpty() || purpose.length() > MAX_PURPOSE_LENGTH
                || purpose.codePoints().anyMatch(Character::isISOControl)) {
            throw new IllegalArgumentException("finalité invalide");
        }
        return purpose;
    }
}
