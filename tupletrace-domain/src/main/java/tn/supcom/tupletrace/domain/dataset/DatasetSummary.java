package tn.supcom.tupletrace.domain.dataset;

import java.util.Objects;

/**
 * Vue d'un jeu avec sa dernière version : c'est ce qu'attend le frontend
 * ({@code {id, name, version, rows, status}}).
 */
public record DatasetSummary(Dataset dataset, int latestVersion, long rowCount) {
    public DatasetSummary {
        Objects.requireNonNull(dataset, "jeu");
        if (latestVersion < 1 || rowCount < 0) {
            throw new IllegalArgumentException("version ou nombre de lignes invalide");
        }
    }
}
