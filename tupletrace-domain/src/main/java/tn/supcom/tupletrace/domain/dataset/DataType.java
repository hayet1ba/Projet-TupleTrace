package tn.supcom.tupletrace.domain.dataset;

/** Type déclaré d'une colonne. Même vocabulaire que la contrainte CHECK de tt.dataset_attribute (V10). */
public enum DataType {
    INTEGER,
    DECIMAL,
    TEXT,
    DATE,
    CATEGORY;

    public boolean numeric() {
        return this == INTEGER || this == DECIMAL;
    }
}
