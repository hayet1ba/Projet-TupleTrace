package tn.supcom.tupletrace.qim.engine;

import tn.supcom.tupletrace.qim.canonical.CanonicalSerializer;
import tn.supcom.tupletrace.qim.canonical.CanonicalTuple;
import tn.supcom.tupletrace.qim.canonical.CanonicalValue;
import tn.supcom.tupletrace.qim.engine.MarkingRefusedException.Code;
import tn.supcom.tupletrace.qim.ingest.ValidatedBatch;
import tn.supcom.tupletrace.qim.schema.DatasetSchema;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Insère le filigrane dans des lots validés (frontière F2 : seul un {@link ValidatedBatch} entre).
 *
 * <p>Pour chaque tuple : s'il est sélectionné et dans la couche WATERMARK, la colonne choisie
 * reçoit le bit HMAC(K_wm, ser_tuple) par quantification. Si un sceau est fourni, une ligne de la
 * couche SEAL reçoit de même le bit de position HMAC(K_stg, ser_tuple) mod n du sceau codé
 * ({@link SealCodec}) ; sans sceau, ces lignes restent intactes. La couche FINGERPRINT est laissée
 * intacte : elle est remplie copie par copie ({@link FingerprintEngine}). Les colonnes CLE et
 * INTERDIT ne sont jamais lues pour être modifiées : seule une colonne ELIGIBLE peut changer.
 *
 * <p>Tout dépassement (précision du type ou tolérance) lève {@link MarkingRefusedException} :
 * le traitement entier doit alors être abandonné. Non thread-safe : une instance par traitement.
 */
public final class MarkingEngine {
    private final DatasetSchema schema;
    private final MarkingPlanner planner;
    private final Map<Integer, QimColumn> columns = new LinkedHashMap<>();
    private final QualityReport.Builder report;
    private final boolean[] sealBits;
    private final KeyedPrf sealPositions;
    private final int[] sealCoverage;

    public MarkingEngine(MarkingKey key, DatasetSchema schema, MarkingParameters parameters) {
        this(key, schema, parameters, null);
    }

    /** @param seal sceau préparé, ou {@code null} : couche SEAL intacte */
    public MarkingEngine(MarkingKey key, DatasetSchema schema, MarkingParameters parameters, SealBits seal) {
        this.schema = Objects.requireNonNull(schema, "schéma");
        if (schema.eligibleAttributes().isEmpty()) {
            throw new MarkingRefusedException(Code.NO_ELIGIBLE_COLUMN, 0);
        }
        this.planner = new MarkingPlanner(key, schema, parameters);
        schema.eligibleAttributes().forEach(a -> columns.put(a.attributeId(), new QimColumn(a)));
        this.report = new QualityReport.Builder(List.copyOf(columns.values()));
        this.sealBits = seal == null ? null : seal.bits();
        this.sealPositions = seal == null ? null
                : new KeyedPrf(key.subkey(KeyUsage.SEAL_POSITION, schema.datasetId(), schema.version()));
        this.sealCoverage = new int[SealCodec.CODED_BITS];
    }

    public MarkedBatch protect(ValidatedBatch batch) {
        Objects.requireNonNull(batch, "lot");
        if (!schema.equals(batch.schema())) {
            throw new MarkingRefusedException(Code.SCHEMA_MISMATCH, 0);
        }
        var marked = new ArrayList<CanonicalTuple>(batch.size());
        for (var tuple : batch.tuples()) {
            marked.add(mark(tuple));
        }
        return new MarkedBatch(schema, marked);
    }

    /** Rapport cumulé de tous les lots traités jusqu'ici. */
    public QualityReport report() {
        return report.build();
    }

    /**
     * Capacité du sceau sur les lots traités jusqu'ici : cellules qui portent un bit du sceau, positions
     * couvertes, et pire nombre d'octets effacés par bloc Reed-Solomon. {@code sufficient} applique la
     * règle d'activation ({@link SealCodec#ACTIVATION_MAX_ERASURES}).
     */
    public record SealCapacity(long sealCells, int positionsCovered, int worstBlockErasures, boolean sufficient) {}

    /** Capacité du sceau mesurée sur les cellules réellement marquées (sans sceau : rien de couvert). */
    public SealCapacity sealCapacity() {
        long cells = 0;
        int covered = 0;
        for (int count : sealCoverage) {
            cells += count;
            if (count > 0) {
                covered++;
            }
        }
        int worst = SealCodec.worstBlockErasures(sealCoverage);
        return new SealCapacity(cells, covered, worst, sealBits != null && worst <= SealCodec.ACTIVATION_MAX_ERASURES);
    }

    private CanonicalTuple mark(CanonicalTuple tuple) {
        report.tuple();
        int markedAttribute = 0;
        long markedUnits = 0;

        var identity = CanonicalSerializer.serializeTuple(schema, tuple);
        var placement = planner.placementOf(identity);
        if (placement.isPresent()) {
            var layer = placement.get().layer();
            report.selected(layer);
            boolean sealed = layer == Layer.SEAL && sealBits != null;
            if (layer == Layer.WATERMARK || sealed) {
                var column = columns.get(placement.get().column().attributeId());
                var before = column.units(valueOf(tuple, column));
                if (before == null) {
                    report.skippedNull();
                } else {
                    int bit;
                    if (sealed) {
                        int position = sealPositions.mod(identity, SealCodec.CODED_BITS);
                        bit = sealBits[position] ? 1 : 0;
                        sealCoverage[position]++;
                    } else {
                        bit = placement.get().watermarkBit();
                    }
                    markedUnits = column.embed(before, bit);
                    markedAttribute = column.attribute().attributeId();
                    report.marked(column, before, markedUnits);
                }
            }
        }

        for (var column : columns.values()) {
            var before = column.units(valueOf(tuple, column));
            if (before != null) {
                boolean isMarked = column.attribute().attributeId() == markedAttribute;
                report.observe(column, before, isMarked ? markedUnits : before);
            }
        }

        if (markedAttribute == 0) {
            return tuple;
        }
        var values = new HashMap<>(tuple.values());
        values.put(markedAttribute, columns.get(markedAttribute).value(markedUnits));
        return CanonicalTuple.of(values);
    }

    private static CanonicalValue valueOf(CanonicalTuple tuple, QimColumn column) {
        return tuple.value(column.attribute().attributeId()).orElse(CanonicalValue.nullValue());
    }
}
