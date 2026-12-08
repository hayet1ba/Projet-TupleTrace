package tn.supcom.tupletrace.qim.engine;

import tn.supcom.tupletrace.qim.schema.DatasetSchema;

import java.util.Objects;
import java.util.Optional;

/**
 * Plan du sceau : la même sélection, la même couche et la même colonne que la protection
 * ({@link MarkingPlanner}, même clé Km), plus la position du bit dans le sceau codé :
 * p = HMAC(K_stg, ser_tuple) mod n (n = {@link SealCodec#CODED_BITS}). Sans la clé, on ne peut savoir
 * ni quelles lignes portent le sceau, ni quelle position elles portent (SR-CON-04).
 */
public final class SealPlanner {
    private final MarkingPlanner planner;
    private final KeyedPrf positions;

    public SealPlanner(MarkingKey key, DatasetSchema schema, MarkingParameters parameters) {
        Objects.requireNonNull(key, "clé");
        this.planner = new MarkingPlanner(key, schema, parameters);
        this.positions = new KeyedPrf(key.subkey(KeyUsage.SEAL_POSITION, schema.datasetId(), schema.version()));
    }

    /** Décision de la protection pour cette identité canonique : vide si la ligne n'est pas sélectionnée. */
    public Optional<MarkingPlanner.Placement> placementOf(byte[] identity) {
        return planner.placementOf(identity);
    }

    /** Position du bit dans le sceau codé ; n'a de sens que pour une ligne de la couche SEAL. */
    public int positionOf(byte[] identity) {
        return positions.mod(identity, SealCodec.CODED_BITS);
    }
}
