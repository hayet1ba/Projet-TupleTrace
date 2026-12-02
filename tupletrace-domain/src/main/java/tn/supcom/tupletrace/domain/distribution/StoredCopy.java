package tn.supcom.tupletrace.domain.distribution;

import java.util.Objects;
import java.util.UUID;

/**
 * Ce qu'il faut pour servir une copie : son fichier chiffré et le SHA-256 de son contenu en clair
 * (SR-INT-04). Usage interne seulement : aucun de ces champs ne sort de l'API.
 */
public record StoredCopy(UUID id, UUID organizationId, UUID distributionId, UUID datasetId, byte[] contentSha256,
                         String storageRef, int keyVersion, int formatVersion) {
    public StoredCopy {
        Objects.requireNonNull(id, "copie");
        Objects.requireNonNull(organizationId, "organisation");
        Objects.requireNonNull(distributionId, "distribution");
        Objects.requireNonNull(datasetId, "jeu");
        Objects.requireNonNull(storageRef, "fichier");
        if (contentSha256 == null || contentSha256.length != 32) {
            throw new IllegalArgumentException("SHA-256 de 32 octets attendu");
        }
        contentSha256 = contentSha256.clone();
    }

    @Override
    public byte[] contentSha256() {
        return contentSha256.clone();
    }
}
