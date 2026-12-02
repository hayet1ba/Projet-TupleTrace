package tn.supcom.tupletrace.domain.distribution;

import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.UUID;

/**
 * Distribution à préparer : la version PROTECTED du jeu et les destinataires prévus avec leur quota.
 * La base vérifie le reste (préparateur GESTIONNAIRE actif, destinataires actifs et non expirés, au
 * plus 30 destinataires distincts par jeu).
 */
public record NewDistribution(UUID id, UUID organizationId, UUID datasetId, UUID versionId, UUID preparedBy,
                              List<Plan> recipients) {
    /** Au plus 30 destinataires par jeu (CdC, OM-2) : une distribution ne peut donc pas en compter plus. */
    public static final int MAX_RECIPIENTS = 30;
    /** Quota de téléchargements par copie (CHECK de V14). */
    public static final int MIN_QUOTA = 1;
    public static final int MAX_QUOTA = 10;

    /** Un destinataire prévu et son quota. */
    public record Plan(UUID recipientId, int quota) {
        public Plan {
            Objects.requireNonNull(recipientId, "destinataire");
            if (quota < MIN_QUOTA || quota > MAX_QUOTA) {
                throw new IllegalArgumentException("quota hors de [" + MIN_QUOTA + ", " + MAX_QUOTA + "]");
            }
        }
    }

    public NewDistribution {
        Objects.requireNonNull(id, "id");
        Objects.requireNonNull(organizationId, "organisation");
        Objects.requireNonNull(datasetId, "jeu");
        Objects.requireNonNull(versionId, "version");
        Objects.requireNonNull(preparedBy, "préparateur");
        Objects.requireNonNull(recipients, "destinataires");
        if (recipients.isEmpty() || recipients.size() > MAX_RECIPIENTS) {
            throw new IllegalArgumentException("de 1 à " + MAX_RECIPIENTS + " destinataires");
        }
        var seen = new HashSet<UUID>();
        for (var plan : recipients) {
            if (!seen.add(Objects.requireNonNull(plan, "destinataire").recipientId())) {
                throw new IllegalArgumentException("destinataire en double");
            }
        }
        recipients = List.copyOf(recipients);
    }
}
