package tn.supcom.tupletrace.api.investigation;

import tn.supcom.tupletrace.api.investigation.InvestigationAnalysis.Attribution;
import tn.supcom.tupletrace.api.investigation.InvestigationAnalysis.Detection;
import tn.supcom.tupletrace.api.investigation.InvestigationAnalysis.Outcome;
import tn.supcom.tupletrace.domain.investigation.IssuedCopy;
import tn.supcom.tupletrace.qim.detect.CopyIdentification;
import tn.supcom.tupletrace.qim.detect.DetectionResult;
import tn.supcom.tupletrace.qim.ingest.SuspectSummary;

import java.time.Instant;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Contenu du rapport d'enquête (SR-NRP-03) : organisation, jeu et versions, empreinte de l'extrait, n, k,
 * p-valeur, seuil, nombre de comparaisons, conclusion, réserves, version de l'algorithme. Ordre des champs
 * fixe (LinkedHashMap) : les octets JSON produits par JsonText sont exactement ceux qui sont signés.
 *
 * <p>Jamais une valeur de l'extrait, jamais une clé ni un code d'empreinte : seulement des comptes, des
 * statistiques et des identifiants.
 */
final class InvestigationReport {
    static final String FORMAT = "tupletrace-investigation-report/1";

    /** Réserves toujours présentes : le rapport formule un indice technique, jamais une accusation. */
    static final List<String> LIMITS = List.of(
            "Retrouver la copie d'un destinataire ne prouve pas que cette personne a divulgué les données : "
                    + "c'est un indice technique, jamais une accusation.",
            "Détection : seuil 1e-6 par protection, divisé par le nombre de protections testées (Bonferroni) ; "
                    + "en dessous de 20 bits lus, aucune conclusion.",
            "Identification : un innocent n'est désigné qu'avec une probabilité au plus 1e-3 par enquête "
                    + "(seuil 1e-3 / N pour N copies candidates) ; un mélange de copies donne un résultat indéterminé.",
            "Les lignes dont la clé apparaît plusieurs fois dans l'extrait sont écartées du calcul.",
            "Le sceau caché, quand il est retrouvé, atteste l'origine du jeu (organisation, original, date, clé) ; "
                    + "il ne désigne aucun destinataire et ne prouve pas que chaque cellule est intacte.");

    private InvestigationReport() {}

    static Map<String, Object> build(UUID investigationId, UUID organization, UUID dataset, UUID investigator,
                                     Instant createdAt, String extractSha256, long extractBytes,
                                     List<Detection> detections, Attribution attribution, SealCheck seal,
                                     Outcome outcome) {
        var report = new LinkedHashMap<String, Object>();
        report.put("format", FORMAT);
        report.put("investigationId", investigationId.toString());
        report.put("organizationId", organization.toString());
        report.put("datasetId", dataset.toString());
        report.put("investigatorId", investigator.toString());
        report.put("createdAt", createdAt.toString());
        report.put("extract", map("sha256", extractSha256, "bytes", extractBytes));
        report.put("conclusion", outcome.conclusion().name());
        report.put("reasons", new ArrayList<Object>(outcome.reasons()));
        report.put("detection", detection(detections));
        report.put("identification", attribution == null ? null : identification(attribution));
        report.put("seal", seal == null ? null : seal(seal));
        report.put("limits", new ArrayList<Object>(LIMITS));
        return report;
    }

    private static Map<String, Object> detection(List<Detection> detections) {
        int comparisons = detections.size();
        var protections = new ArrayList<Object>();
        for (var detection : detections) {
            var target = detection.target();
            DetectionResult result = detection.result();
            var item = new LinkedHashMap<String, Object>();
            item.put("protectionId", target.protectionId().toString());
            item.put("protectedVersionId", target.protectedVersionId().toString());
            item.put("protectedVersionNo", target.protectedVersionNo());
            item.put("schemaVersion", target.schemaVersion());
            item.put("schemeVersion", target.schemeVersion());
            item.put("markingKeyVersion", target.markingKeyVersion());
            item.put("engineVerdict", result.verdict().name());
            item.put("recognized", detection.significant());
            item.put("reason", result.reason().name());
            item.put("n", result.bitsRead());
            item.put("k", result.bitsMatching());
            item.put("pValue", result.pValue());
            item.put("log10PValue", result.log10PValue());
            item.put("extractRead", summary(result.extract()));
            protections.add(item);
        }
        var detection = new LinkedHashMap<String, Object>();
        detection.put("comparisons", comparisons);
        detection.put("engineThreshold", DetectionResult.THRESHOLD);
        detection.put("correctedThreshold", InvestigationAnalysis.correctedThreshold(comparisons));
        detection.put("correction", "BONFERRONI");
        detection.put("minimumBits", DetectionResult.MINIMUM_BITS);
        detection.put("protections", protections);
        return detection;
    }

    private static Map<String, Object> identification(Attribution attribution) {
        var item = new LinkedHashMap<String, Object>();
        item.put("protectionId", attribution.target().protectionId().toString());
        item.put("candidates", attribution.candidates().size());
        item.put("skippedBecause", attribution.skippedBecause());
        CopyIdentification identification = attribution.identification();
        if (identification != null) {
            item.put("engineVerdict", identification.verdict().name());
            item.put("reason", identification.reason().name());
            item.put("alpha", CopyIdentification.ALPHA);
            item.put("threshold", identification.threshold());
            item.put("cellsRead", identification.cellsRead());
            item.put("positionsWithVotes", identification.positionsWithVotes());
            item.put("positionsDecided", identification.positionsDecided());
            item.put("minimumPositions", CopyIdentification.MINIMUM_POSITIONS);
            item.put("minorityShare", identification.minorityShare());
            item.put("maximumMinorityShare", CopyIdentification.MAXIMUM_MINORITY_SHARE);
            var scores = new ArrayList<Object>();
            for (var score : identification.candidates()) {
                var copy = find(attribution.candidates(), score.copyId());
                var row = new LinkedHashMap<String, Object>();
                row.put("copyId", score.copyId().toString());
                row.put("recipientId", copy == null ? null : copy.recipientId().toString());
                row.put("distributionId", copy == null ? null : copy.distributionId().toString());
                row.put("matches", score.matches());
                row.put("pValue", score.pValue());
                row.put("log10PValue", score.log10PValue());
                scores.add(row);
            }
            item.put("scores", scores);
            item.put("extractRead", summary(identification.extract()));
        }
        IssuedCopy copy = attribution.copy();
        if (copy == null) {
            item.put("copy", null);
        } else {
            var hex = HexFormat.of();
            item.put("copy", map(
                    "copyId", copy.copyId().toString(),
                    "recipientId", copy.recipientId().toString(),
                    "recipientUserId", copy.recipientUserId().toString(),
                    "distributionId", copy.distributionId().toString(),
                    "registry", map(
                            "sequenceNo", copy.sequenceNo(),
                            "entryHash", hex.formatHex(copy.entryHash()),
                            "contentSha256", hex.formatHex(copy.contentSha256()),
                            "signingKeyId", copy.signingKeyId() == null ? null : copy.signingKeyId().toString(),
                            "signatureVerified", attribution.registryVerified(),
                            "corrected", copy.corrected())));
        }
        return item;
    }

    /** Section « sceau » : lecture, puis champs du sceau comparés à la base (BF-STG-02). */
    private static Map<String, Object> seal(SealCheck seal) {
        var item = new LinkedHashMap<String, Object>();
        item.put("protectionId", seal.target().protectionId().toString());
        item.put("status", seal.status());
        var reading = seal.reading();
        if (reading != null) {
            item.put("cellsRead", reading.cellsRead());
            item.put("positionsCovered", reading.positionsCovered());
            item.put("erasedBytes", reading.erasedBytes());
            item.put("correctedErrors", reading.correctedErrors());
        }
        var fields = seal.fields();
        if (fields == null) {
            item.put("content", null);
            return item;
        }
        item.put("content", map(
                "format", fields.format(),
                "datasetId", fields.datasetId().toString(),
                "sealedAt", fields.sealedAt().toString(),
                "keyId", seal.keyId() == null ? null : seal.keyId().toString(),
                "signatureVerified", seal.signatureVerified(),
                "publicKeyMatchesCertificate", seal.publicKeyMatches(),
                "datasetMatches", seal.datasetMatches(),
                "organizationMatches", seal.ownerMatches(),
                "originalMatches", seal.originalMatches(),
                "consistent", seal.consistent()));
        return item;
    }

    private static Map<String, Object> summary(SuspectSummary extract) {
        return map("rowsRead", extract.rowsRead(), "rowsSkipped", extract.rowsSkipped(),
                "rowsWithRepeatedKey", extract.rowsWithRepeatedKey(), "keyColumnsPresent", extract.keyColumnsPresent(),
                "ambiguousHeader", extract.ambiguousHeader());
    }

    private static IssuedCopy find(List<IssuedCopy> copies, UUID copyId) {
        for (var copy : copies) {
            if (copy.copyId().equals(copyId)) {
                return copy;
            }
        }
        return null;
    }

    /** Petite table ordonnée : clé, valeur, clé, valeur... */
    private static Map<String, Object> map(Object... pairs) {
        var map = new LinkedHashMap<String, Object>();
        for (int i = 0; i < pairs.length; i += 2) {
            map.put((String) pairs[i], pairs[i + 1]);
        }
        return map;
    }
}
