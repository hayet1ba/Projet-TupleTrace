package tn.supcom.tupletrace.qim.engine;

import tn.supcom.tupletrace.qim.schema.DatasetSchema;

import java.util.Objects;
import java.util.Optional;

/**
 * Plan de l'empreinte : la même sélection, la même couche et la même colonne que la protection
 * ({@link MarkingPlanner}, même clé Km), plus la position du bit dans le code :
 * j = HMAC(K_fppos, ser_tuple) mod 64. K_fppos est la même pour toutes les copies du jeu ; seul le
 * code change d'une copie à l'autre. Comme pour le filigrane, rien ne dépend de la position d'une
 * ligne ou d'une colonne dans le fichier, ni des valeurs que le marquage modifie.
 */
public final class FingerprintPlanner {
    private final MarkingPlanner planner;
    private final KeyedPrf positions;

    public FingerprintPlanner(MarkingKey key, DatasetSchema schema, MarkingParameters parameters) {
        Objects.requireNonNull(key, "clé");
        this.planner = new MarkingPlanner(key, schema, parameters);
        this.positions = new KeyedPrf(key.subkey(KeyUsage.FINGERPRINT_POSITION, schema.datasetId(), schema.version()));
    }

    public DatasetSchema schema() {
        return planner.schema();
    }

    /** Décision de la protection pour cette identité canonique : vide si la ligne n'est pas sélectionnée. */
    public Optional<MarkingPlanner.Placement> placementOf(byte[] identity) {
        return planner.placementOf(identity);
    }

    /** Position du bit dans le code ; n'a de sens que pour une ligne de la couche FINGERPRINT. */
    public int positionOf(byte[] identity) {
        return positions.mod(identity, FingerprintCode.LENGTH);
    }
}
