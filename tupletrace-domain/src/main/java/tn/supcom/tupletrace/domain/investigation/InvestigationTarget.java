package tn.supcom.tupletrace.domain.investigation;

import java.time.Instant;
import java.util.Objects;
import java.util.UUID;

/**
 * Une protection d'un jeu (tt.dataset_protection), telle que l'enquête en a besoin pour redériver la
 * clé de marquage et relire l'extrait avec le bon schéma. Aucune clé, aucun nom de fichier.
 *
 * @param sourceVersionId    version ORIGINAL marquée : elle entre dans la dérivation de la clé
 * @param protectedVersionId version PROTECTED produite : les copies en dérivent
 * @param protectedVersionNo numéro de la version protégée, pour le rapport
 * @param schemaVersion      version du schéma de la version protégée
 * @param schemeVersion      version de l'algorithme de marquage
 * @param markingKeyVersion  numéro du secret de marquage
 * @param gamma              paramètre de sélection des lignes utilisé à la protection
 * @param originalSha256     SHA-256 de la version ORIGINAL marquée (tt.dataset_protection.source_sha256),
 *                           comparé à celui que désigne le sceau (32 octets)
 */
public record InvestigationTarget(UUID protectionId, UUID organizationId, UUID datasetId, UUID sourceVersionId,
                                  UUID protectedVersionId, int protectedVersionNo, int schemaVersion,
                                  int schemeVersion, int markingKeyVersion, int gamma, Instant protectedAt,
                                  byte[] originalSha256) {
    public InvestigationTarget {
        Objects.requireNonNull(protectionId, "protection");
        Objects.requireNonNull(organizationId, "organisation");
        Objects.requireNonNull(datasetId, "jeu");
        Objects.requireNonNull(sourceVersionId, "version source");
        Objects.requireNonNull(protectedVersionId, "version protégée");
        Objects.requireNonNull(protectedAt, "date");
        if (originalSha256 == null || originalSha256.length != 32) {
            throw new IllegalArgumentException("SHA-256 de 32 octets attendu");
        }
        originalSha256 = originalSha256.clone();
    }

    @Override
    public byte[] originalSha256() {
        return originalSha256.clone();
    }

    /** Égalité par identité de la protection (le tableau d'octets n'entre pas dans equals d'un record). */
    @Override
    public boolean equals(Object other) {
        return other instanceof InvestigationTarget target && protectionId.equals(target.protectionId);
    }

    @Override
    public int hashCode() {
        return protectionId.hashCode();
    }
}
