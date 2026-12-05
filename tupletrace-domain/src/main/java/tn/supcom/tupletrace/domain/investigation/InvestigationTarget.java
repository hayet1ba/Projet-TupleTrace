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
 */
public record InvestigationTarget(UUID protectionId, UUID organizationId, UUID datasetId, UUID sourceVersionId,
                                  UUID protectedVersionId, int protectedVersionNo, int schemaVersion,
                                  int schemeVersion, int markingKeyVersion, int gamma, Instant protectedAt) {
    public InvestigationTarget {
        Objects.requireNonNull(protectionId, "protection");
        Objects.requireNonNull(organizationId, "organisation");
        Objects.requireNonNull(datasetId, "jeu");
        Objects.requireNonNull(sourceVersionId, "version source");
        Objects.requireNonNull(protectedVersionId, "version protégée");
        Objects.requireNonNull(protectedAt, "date");
    }
}
