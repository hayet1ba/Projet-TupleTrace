package tn.supcom.tupletrace.domain.distribution;

import java.util.Objects;
import java.util.UUID;

/**
 * Lien de téléchargement créé par le destinataire de la copie (V16). Seul le SHA-256 du jeton est
 * stocké ; le jeton lui-même n'est rendu qu'une fois, dans la réponse de création.
 *
 * @param ttlMinutes durée de vie, 24 h au plus (SR-AUT-06) ; l'expiration est calculée par la base
 */
public record NewDownloadLink(UUID id, UUID organizationId, UUID distributionId, UUID copyId, UUID createdBy,
                              byte[] tokenSha256, int maxUses, int ttlMinutes) {
    public static final int MIN_USES = 1;
    public static final int MAX_USES = 10;
    public static final int MIN_TTL_MINUTES = 1;
    public static final int MAX_TTL_MINUTES = 24 * 60;

    public NewDownloadLink {
        Objects.requireNonNull(id, "lien");
        Objects.requireNonNull(organizationId, "organisation");
        Objects.requireNonNull(distributionId, "distribution");
        Objects.requireNonNull(copyId, "copie");
        Objects.requireNonNull(createdBy, "auteur");
        if (tokenSha256 == null || tokenSha256.length != 32) {
            throw new IllegalArgumentException("SHA-256 du jeton de 32 octets attendu");
        }
        if (maxUses < MIN_USES || maxUses > MAX_USES) {
            throw new IllegalArgumentException("usages hors de [1, 10]");
        }
        if (ttlMinutes < MIN_TTL_MINUTES || ttlMinutes > MAX_TTL_MINUTES) {
            throw new IllegalArgumentException("durée de vie hors de [1, 1440] minutes");
        }
        tokenSha256 = tokenSha256.clone();
    }

    @Override
    public byte[] tokenSha256() {
        return tokenSha256.clone();
    }

    @Override
    public String toString() {
        return "NewDownloadLink[id=" + id + ", copyId=" + copyId + ", maxUses=" + maxUses + ", ttlMinutes=" + ttlMinutes + "]";
    }
}
