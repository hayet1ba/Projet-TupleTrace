package tn.supcom.tupletrace.domain.dataset;

import java.time.Instant;
import java.util.Objects;
import java.util.UUID;

/** Un jeu de données tel qu'il est enregistré dans tt.dataset. */
public record Dataset(UUID id, UUID organizationId, String name, DatasetStatus status,
                      UUID createdBy, Instant createdAt) {
    public static final int MAX_NAME_LENGTH = 200;

    public Dataset {
        Objects.requireNonNull(id, "id");
        Objects.requireNonNull(organizationId, "organisation");
        requireValidName(name);
        Objects.requireNonNull(status, "statut");
        Objects.requireNonNull(createdBy, "auteur");
        Objects.requireNonNull(createdAt, "date");
    }

    /** Même règle que le CHECK de V10 : 1 à 200 caractères utiles, aucun caractère de contrôle. */
    public static String requireValidName(String name) {
        Objects.requireNonNull(name, "nom");
        if (name.strip().isEmpty() || name.strip().length() > MAX_NAME_LENGTH
                || name.codePoints().anyMatch(Character::isISOControl)) {
            throw new IllegalArgumentException("nom de jeu invalide");
        }
        return name;
    }
}
