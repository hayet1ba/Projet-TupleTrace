package tn.supcom.tupletrace.qim.detect;

import tn.supcom.tupletrace.qim.canonical.CanonicalSerializer;
import tn.supcom.tupletrace.qim.detect.CopyIdentification.CandidateScore;
import tn.supcom.tupletrace.qim.detect.CopyIdentification.Reason;
import tn.supcom.tupletrace.qim.detect.CopyIdentification.Verdict;
import tn.supcom.tupletrace.qim.engine.FingerprintCode;
import tn.supcom.tupletrace.qim.engine.FingerprintPlanner;
import tn.supcom.tupletrace.qim.engine.Layer;
import tn.supcom.tupletrace.qim.engine.MarkingKey;
import tn.supcom.tupletrace.qim.engine.MarkingParameters;
import tn.supcom.tupletrace.qim.engine.QimColumn;
import tn.supcom.tupletrace.qim.ingest.CsvFormat;
import tn.supcom.tupletrace.qim.ingest.CsvLimits;
import tn.supcom.tupletrace.qim.ingest.SuspectCsvReader;
import tn.supcom.tupletrace.qim.schema.DatasetSchema;

import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;

/**
 * Identifie, parmi au plus 30 copies candidates, celle dont provient un extrait suspect.
 *
 * <ol>
 *   <li>Pour chaque ligne de l'extrait de la couche FINGERPRINT (pk répétées écartées, comme pour
 *       le filigrane), on relit la parité de round(x/δ) dans la colonne choisie : c'est un vote
 *       pour le bit de la position j = HMAC(K_fppos, ser_tuple) mod 64.</li>
 *   <li>Une position est décidée si une majorité stricte s'y dégage ; on obtient un code relu sur
 *       m positions.</li>
 *   <li>Pour chaque candidat, k = nombre de positions décidées où son code concorde. Sous H0
 *       (l'extrait ne vient pas de cette copie), son code, dérivé d'une sous-clé propre, est
 *       indépendant du code relu : k ~ Binomiale(m, 1/2). Le test se fait <b>par position</b> et non
 *       par cellule, car toutes les cellules d'une position portent le même bit.</li>
 *   <li>Seuil α/N (Bonferroni) : la probabilité d'accuser à tort l'un des N candidats est ≤ α.</li>
 * </ol>
 */
public final class CopyIdentifier {
    private final MarkingKey key;
    private final DatasetSchema schema;
    private final FingerprintPlanner planner;
    private final Map<Integer, QimColumn> columns = new HashMap<>();

    public CopyIdentifier(MarkingKey key, DatasetSchema schema, MarkingParameters parameters) {
        this.key = Objects.requireNonNull(key, "clé");
        this.schema = Objects.requireNonNull(schema, "schéma");
        this.planner = new FingerprintPlanner(key, schema, parameters);
        schema.eligibleAttributes().forEach(a -> columns.put(a.attributeId(), new QimColumn(a)));
    }

    /**
     * @param candidates ids des copies candidates (celles du registre pour ce jeu), distincts,
     *                   au plus {@link CopyIdentification#MAX_CANDIDATES}
     * @throws IllegalArgumentException si la liste contient un id nul, un doublon ou trop d'ids
     */
    public CopyIdentification identify(InputStream suspect, CsvFormat format, CsvLimits limits,
                                       List<UUID> candidates) throws IOException {
        var codes = codesOf(candidates);

        // Vote de chaque cellule d'empreinte, indexé par l'identité de sa pk : position * 2 + bit.
        var votes = new HashMap<ByteBuffer, Integer>();
        var summary = new SuspectCsvReader(schema, format, limits).read(suspect, row -> {
            var identity = CanonicalSerializer.serializeTuple(schema, row.key());
            if (row.repeatedKey()) {
                votes.remove(ByteBuffer.wrap(identity));
                return;
            }
            var placement = planner.placementOf(identity);
            if (placement.isEmpty() || placement.get().layer() != Layer.FINGERPRINT) {
                return;
            }
            var column = columns.get(placement.get().column().attributeId());
            row.number(column.attribute().attributeId()).ifPresent(value -> votes.put(
                    ByteBuffer.wrap(identity), planner.positionOf(identity) * 2 + column.extract(value)));
        });

        var ones = new long[FingerprintCode.LENGTH];
        var zeros = new long[FingerprintCode.LENGTH];
        for (int vote : votes.values()) {
            if ((vote & 1) == 1) {
                ones[vote >> 1]++;
            } else {
                zeros[vote >> 1]++;
            }
        }
        var decided = new int[FingerprintCode.LENGTH];       // -1 : position non décidée
        int withVotes = 0;
        int m = 0;
        long minority = 0;
        long total = 0;
        for (int j = 0; j < FingerprintCode.LENGTH; j++) {
            decided[j] = ones[j] > zeros[j] ? 1 : zeros[j] > ones[j] ? 0 : -1;
            if (ones[j] + zeros[j] > 0) {
                withVotes++;
            }
            if (decided[j] >= 0) {
                m++;
            }
            minority += Math.min(ones[j], zeros[j]);
            total += ones[j] + zeros[j];
        }
        double minorityShare = total == 0 ? 0 : (double) minority / total;
        double threshold = CopyIdentification.ALPHA / Math.max(1, candidates.size());

        var scores = new ArrayList<CandidateScore>(candidates.size());
        for (int i = 0; i < candidates.size(); i++) {
            int k = 0;
            for (int j = 0; j < FingerprintCode.LENGTH; j++) {
                if (decided[j] >= 0 && codes.get(i).bit(j) == decided[j]) {
                    k++;
                }
            }
            scores.add(new CandidateScore(candidates.get(i), k,
                    BinomialTest.upperTail(m, k), BinomialTest.log10UpperTail(m, k)));
        }

        Reason reason;
        if (!summary.keyColumnsPresent()) {
            reason = Reason.MISSING_KEY_COLUMN;
        } else if (summary.ambiguousHeader()) {
            reason = Reason.AMBIGUOUS_HEADER;
        } else if (candidates.isEmpty()) {
            reason = Reason.NO_CANDIDATE;
        } else if (m < CopyIdentification.MINIMUM_POSITIONS) {
            reason = Reason.INSUFFICIENT_POSITIONS;
        } else if (minorityShare > CopyIdentification.MAXIMUM_MINORITY_SHARE) {
            reason = Reason.CONFLICTING_VOTES;
        } else {
            reason = Reason.NONE;
        }
        var plausible = scores.stream().filter(s -> s.pValue() < threshold).toList();
        if (reason == Reason.NONE && plausible.size() > 1) {
            reason = Reason.SEVERAL_PLAUSIBLE;
        }
        Verdict verdict = reason != Reason.NONE ? Verdict.INDETERMINE
                : plausible.isEmpty() ? Verdict.NON_IDENTIFIEE : Verdict.IDENTIFIEE;
        UUID copy = verdict == Verdict.IDENTIFIEE ? plausible.getFirst().copyId() : null;
        return new CopyIdentification(verdict, copy, votes.size(), withVotes, m, minorityShare, threshold,
                scores, reason, summary);
    }

    private List<FingerprintCode> codesOf(List<UUID> candidates) {
        Objects.requireNonNull(candidates, "candidats");
        if (candidates.size() > CopyIdentification.MAX_CANDIDATES) {
            throw new IllegalArgumentException("au plus " + CopyIdentification.MAX_CANDIDATES + " candidats");
        }
        var seen = new HashSet<UUID>();
        var codes = new ArrayList<FingerprintCode>(candidates.size());
        for (var candidate : candidates) {
            if (candidate == null || !seen.add(candidate)) {
                throw new IllegalArgumentException("candidat nul ou en double");
            }
            codes.add(FingerprintCode.derive(key, schema, candidate));
        }
        return codes;
    }
}
