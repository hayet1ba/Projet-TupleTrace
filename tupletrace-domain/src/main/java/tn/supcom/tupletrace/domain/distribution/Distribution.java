package tn.supcom.tupletrace.domain.distribution;

import java.time.Instant;
import java.util.Objects;
import java.util.UUID;

/**
 * Une distribution telle qu'elle est lue (tt.distribution, V14), avec le nom du jeu et le nombre de
 * destinataires prévus. La version distribuée n'est pas exposée : c'est toujours la version PROTECTED.
 *
 * @param failureCode motif d'un état FAILED (CANCELLED, GENERATION_FAILED...), sinon null
 * @param validatedBy validateur, null tant que la distribution n'est pas validée
 */
public record Distribution(UUID id, UUID organizationId, UUID datasetId, String datasetName,
                           DistributionState state, String failureCode, UUID preparedBy, Instant preparedAt,
                           UUID validatedBy, Instant validatedAt, Instant endedAt, int recipientCount) {
    public Distribution {
        Objects.requireNonNull(id, "id");
        Objects.requireNonNull(organizationId, "organisation");
        Objects.requireNonNull(datasetId, "jeu");
        Objects.requireNonNull(datasetName, "nom du jeu");
        Objects.requireNonNull(state, "état");
        Objects.requireNonNull(preparedBy, "préparateur");
        Objects.requireNonNull(preparedAt, "date de préparation");
        if (recipientCount < 0) {
            throw new IllegalArgumentException("nombre de destinataires négatif");
        }
    }
}
