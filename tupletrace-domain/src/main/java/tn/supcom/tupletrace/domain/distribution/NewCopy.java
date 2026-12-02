package tn.supcom.tupletrace.domain.distribution;

import java.util.Objects;
import java.util.UUID;

/**
 * Copie individualisée, déjà écrite et chiffrée, à enregistrer dans tt.distribution_copy pendant la
 * transaction de validation.
 *
 * @param contentSha256 SHA-256 des octets en clair de la copie (SR-INT-04)
 */
public record NewCopy(UUID id, UUID organizationId, UUID distributionId, UUID recipientId, UUID datasetId,
                      UUID sourceVersionId, long rowCount, byte[] contentSha256, String storageRef, int keyVersion,
                      int formatVersion, int schemeVersion, int markingKeyVersion) {
    public NewCopy {
        Objects.requireNonNull(id, "copie");
        Objects.requireNonNull(organizationId, "organisation");
        Objects.requireNonNull(distributionId, "distribution");
        Objects.requireNonNull(recipientId, "destinataire");
        Objects.requireNonNull(datasetId, "jeu");
        Objects.requireNonNull(sourceVersionId, "version source");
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
