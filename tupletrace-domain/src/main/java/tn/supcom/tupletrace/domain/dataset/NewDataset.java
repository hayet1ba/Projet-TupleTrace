package tn.supcom.tupletrace.domain.dataset;

import java.util.Objects;
import java.util.UUID;

/**
 * Données nécessaires pour créer un jeu. L'identifiant est choisi par le serveur ; l'organisation
 * et l'auteur viennent de l'identité authentifiée, jamais de la requête du client.
 */
public record NewDataset(UUID id, UUID organizationId, String name, UUID createdBy) {
    public NewDataset {
        Objects.requireNonNull(id, "id");
        Objects.requireNonNull(organizationId, "organisation");
        Dataset.requireValidName(name);
        Objects.requireNonNull(createdBy, "auteur");
    }
}
