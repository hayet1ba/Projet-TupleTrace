package tn.supcom.tupletrace.qim.detect;

import tn.supcom.tupletrace.qim.canonical.CanonicalSerializer;
import tn.supcom.tupletrace.qim.engine.Layer;
import tn.supcom.tupletrace.qim.engine.MarkingKey;
import tn.supcom.tupletrace.qim.engine.MarkingParameters;
import tn.supcom.tupletrace.qim.engine.QimColumn;
import tn.supcom.tupletrace.qim.engine.SealCipher;
import tn.supcom.tupletrace.qim.engine.SealCodec;
import tn.supcom.tupletrace.qim.engine.SealPlanner;
import tn.supcom.tupletrace.qim.ingest.CsvFormat;
import tn.supcom.tupletrace.qim.ingest.CsvLimits;
import tn.supcom.tupletrace.qim.ingest.SuspectCsvReader;
import tn.supcom.tupletrace.qim.schema.DatasetSchema;

import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.util.HashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * Relit le sceau dans un extrait suspect. Pour chaque ligne de la couche SEAL (retrouvée avec la clé),
 * on relit la parité de la cellule choisie et on la compte comme un vote pour la position
 * HMAC(K_stg, pk) mod n. La majorité de chaque position donne un bit ; Reed-Solomon reconstruit le
 * sceau chiffré malgré les positions manquantes ; AES-GCM l'authentifie.
 *
 * <p>Comme pour le filigrane, une pk répétée rend ses lignes ambiguës : toutes ses occurrences sont
 * écartées. Seules les lignes de la couche SEAL (~7 % avec γ = 5) sont gardées en mémoire.
 */
public final class SealReader {
    private final DatasetSchema schema;
    private final MarkingKey key;
    private final SealPlanner planner;
    private final Map<Integer, QimColumn> columns = new HashMap<>();

    public SealReader(MarkingKey key, DatasetSchema schema, MarkingParameters parameters) {
        this.key = Objects.requireNonNull(key, "clé");
        this.schema = Objects.requireNonNull(schema, "schéma");
        this.planner = new SealPlanner(key, schema, parameters);
        schema.eligibleAttributes().forEach(a -> columns.put(a.attributeId(), new QimColumn(a)));
    }

    public SealReading read(InputStream suspect, CsvFormat format, CsvLimits limits) throws IOException {
        // Vote de chaque ligne du sceau, indexé par l'identité de sa pk : {position, bit}.
        var votes = new HashMap<ByteBuffer, int[]>();
        var summary = new SuspectCsvReader(schema, format, limits).read(suspect, row -> {
            var identity = CanonicalSerializer.serializeTuple(schema, row.key());
            if (row.repeatedKey()) {
                votes.remove(ByteBuffer.wrap(identity));
                return;
            }
            var placement = planner.placementOf(identity);
            if (placement.isEmpty() || placement.get().layer() != Layer.SEAL) {
                return;
            }
            var column = columns.get(placement.get().column().attributeId());
            row.number(column.attribute().attributeId()).ifPresent(value -> votes.put(ByteBuffer.wrap(identity),
                    new int[] {planner.positionOf(identity), column.extract(value)}));
        });
        if (!summary.keyColumnsPresent()) {
            return new SealReading(SealReading.Status.MISSING_KEY_COLUMN, Optional.empty(), 0, 0, 0, 0, summary);
        }
        if (summary.ambiguousHeader()) {
            return new SealReading(SealReading.Status.AMBIGUOUS_HEADER, Optional.empty(), 0, 0, 0, 0, summary);
        }
        int[] zeros = new int[SealCodec.CODED_BITS];
        int[] ones = new int[SealCodec.CODED_BITS];
        for (int[] vote : votes.values()) {
            if (vote[1] == 1) {
                ones[vote[0]]++;
            } else {
                zeros[vote[0]]++;
            }
        }
        var decoded = SealCodec.decode(zeros, ones);
        if (decoded.sealed().isEmpty()) {
            return new SealReading(SealReading.Status.INSUFFICIENT_DATA, Optional.empty(), votes.size(),
                    decoded.positionsCovered(), decoded.erasedBytes(), 0, summary);
        }
        var content = SealCipher.open(key, schema, decoded.sealed().get());
        return new SealReading(content.isPresent() ? SealReading.Status.RECOVERED : SealReading.Status.NOT_AUTHENTIC,
                content, votes.size(), decoded.positionsCovered(), decoded.erasedBytes(),
                content.isPresent() ? decoded.correctedErrors() : 0, summary);
    }
}
