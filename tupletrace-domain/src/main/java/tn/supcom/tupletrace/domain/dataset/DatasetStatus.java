package tn.supcom.tupletrace.domain.dataset;

/** Statut d'un jeu. Même vocabulaire que la contrainte CHECK de tt.dataset (V10). */
public enum DatasetStatus {
    IMPORTED,
    PROTECTED,
    FAILED;

    /** Seule évolution permise : IMPORTED vers PROTECTED ou FAILED. Le trigger V10 applique la même règle. */
    public boolean canBecome(DatasetStatus next) {
        return this == IMPORTED && (next == PROTECTED || next == FAILED);
    }
}
