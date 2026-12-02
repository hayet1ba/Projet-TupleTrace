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
import java.util.UUID;

/**
 * Individualise une version PROTECTED : inscrit le code de la copie dans la couche FINGERPRINT.
 *
 * <p>Pour chaque tuple, avec la même clé Km que la protection :
 * <ul>
 *   <li>ligne de la couche WATERMARK : la cellule n'est <b>pas modifiée</b> ; sa parité est
 *       vérifiée. Si elle n'est pas le bit attendu, la source n'est pas une version protégée par
 *       cette clé : refus {@link Code#SOURCE_NOT_PROTECTED} ;</li>
 *   <li>ligne de la couche FINGERPRINT : la colonne choisie reçoit le bit j du code de la copie,
 *       par la même quantification (écart ≤ δ ≤ T). La protection a laissé cette cellule intacte :
 *       c'est donc la seule modification qu'elle subit depuis l'original ;</li>
 *   <li>toute autre ligne ou colonne : inchangée.</li>
 * </ul>
 * Les colonnes CLE ne sont jamais modifiées : l'identité, donc la sélection, la couche, la colonne
 * et la position, est la même sur la copie que sur la source.
 *
 * <p>Le rapport reprend le format de {@link QualityReport} : {@code markedCells} y compte les
 * cellules d'empreinte, et les écarts sont mesurés par rapport à la version PROTECTED (égale à
 * l'original sur ces cellules). Non thread-safe : une instance par traitement.
 */
public final class FingerprintEngine {
    private final DatasetSchema schema;
    private final FingerprintPlanner planner;
    private final FingerprintCode code;
    private final Map<Integer, QimColumn> columns = new LinkedHashMap<>();
    private final QualityReport.Builder report;
    private long verifiedWatermarkCells;

    public FingerprintEngine(MarkingKey key, DatasetSchema schema, MarkingParameters parameters, UUID copyId) {
        this.schema = Objects.requireNonNull(schema, "schéma");
        Objects.requireNonNull(copyId, "id_copie");
        if (schema.eligibleAttributes().isEmpty()) {
            throw new MarkingRefusedException(Code.NO_ELIGIBLE_COLUMN, 0);
        }
        this.planner = new FingerprintPlanner(key, schema, parameters);
        this.code = FingerprintCode.derive(key, schema, copyId);
        schema.eligibleAttributes().forEach(a -> columns.put(a.attributeId(), new QimColumn(a)));
        this.report = new QualityReport.Builder(List.copyOf(columns.values()));
    }

    public MarkedBatch individualize(ValidatedBatch batch) {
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

    /** Cellules du filigrane non vides dont la parité a été vérifiée dans la source. */
    public long verifiedWatermarkCells() {
        return verifiedWatermarkCells;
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
            var column = columns.get(placement.get().column().attributeId());
            var before = column.units(valueOf(tuple, column));
            if (layer == Layer.WATERMARK && before != null) {
                if (column.extract(before) != placement.get().watermarkBit()) {
                    throw new MarkingRefusedException(Code.SOURCE_NOT_PROTECTED, 0);
                }
                verifiedWatermarkCells++;
            } else if (layer == Layer.FINGERPRINT) {
                if (before == null) {
                    report.skippedNull();
                } else {
                    markedUnits = column.embed(before, code.bit(planner.positionOf(identity)));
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
