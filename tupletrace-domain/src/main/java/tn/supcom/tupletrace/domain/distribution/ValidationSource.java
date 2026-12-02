package tn.supcom.tupletrace.domain.distribution;

import java.util.List;
import java.util.Objects;
import java.util.UUID;

/**
 * Tout ce qu'il faut pour valider une distribution, lu en une courte transaction : la distribution,
 * sa version PROTECTED (fichier chiffré, empreinte, nombre de lignes), la protection qui l'a produite
 * (clé et algorithme de marquage) et ses destinataires prévus. Usage interne seulement.
 *
 * @param protectionFound    {@code false} si aucune ligne tt.dataset_protection ne correspond à la
 *                           version distribuée : incohérence, la validation est refusée (intégrité)
 * @param originalVersionId  version ORIGINAL d'où la PROTECTED dérive : elle entre dans la
 *                           dérivation de la clé de marquage, comme lors de la protection
 */
public record ValidationSource(UUID distributionId, UUID organizationId, UUID datasetId, DistributionState state,
                               UUID preparedBy, UUID protectedVersionId, String storageRef, int storageKeyVersion,
                               int formatVersion, byte[] contentSha256, long rowCount, int schemaVersion,
                               boolean protectionFound, UUID originalVersionId, int schemeVersion,
                               int markingKeyVersion, int gamma, List<UUID> recipientIds) {
    public ValidationSource {
        Objects.requireNonNull(distributionId, "distribution");
        Objects.requireNonNull(organizationId, "organisation");
        Objects.requireNonNull(datasetId, "jeu");
        Objects.requireNonNull(state, "état");
        Objects.requireNonNull(preparedBy, "préparateur");
        Objects.requireNonNull(protectedVersionId, "version protégée");
        Objects.requireNonNull(storageRef, "fichier");
        if (contentSha256 == null || contentSha256.length != 32) {
            throw new IllegalArgumentException("SHA-256 de 32 octets attendu");
        }
        contentSha256 = contentSha256.clone();
        recipientIds = List.copyOf(recipientIds);
    }

    @Override
    public byte[] contentSha256() {
        return contentSha256.clone();
    }
}
