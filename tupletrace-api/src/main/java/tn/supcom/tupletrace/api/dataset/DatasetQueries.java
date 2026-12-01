package tn.supcom.tupletrace.api.dataset;

import tn.supcom.tupletrace.domain.dataset.DatasetProtection;
import tn.supcom.tupletrace.domain.dataset.DatasetStatus;
import tn.supcom.tupletrace.domain.dataset.DatasetSummary;
import tn.supcom.tupletrace.domain.dataset.jdbc.DatasetProtectionRepository;
import tn.supcom.tupletrace.domain.dataset.jdbc.DatasetRepository;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

/**
 * Lectures de {@code GET /api/datasets} et {@code GET /api/datasets/{id}}, toujours filtrées par
 * l'organisation de l'identité. Elles n'ont besoin que de la base : ni clé, ni stockage.
 *
 * <p>Les réponses n'exposent aucun champ interne : ni nom de fichier, ni empreinte, ni numéro de
 * clé, ni identifiant d'organisation ou d'auteur. Le rapport de qualité n'a jamais de min/max.
 */
final class DatasetQueries {
    private final DatasetRepository datasets = new DatasetRepository();
    private final DatasetProtectionRepository protections = new DatasetProtectionRepository();

    /** Les jeux de l'organisation, du plus récent au plus ancien (au plus {@link DatasetRepository#MAX_LIST}). */
    List<Map<String, Object>> list(BusinessTransactions transactions, UUID organization) throws Exception {
        var summaries = transactions.run(db -> datasets.listSummaries(db, organization, DatasetRepository.MAX_LIST));
        var body = new ArrayList<Map<String, Object>>(summaries.size());
        for (var summary : summaries) {
            body.add(DatasetResource.json(summary));
        }
        return body;
    }

    /** Un jeu de l'organisation, avec sa protection s'il est protégé ; vide sinon (404 uniforme). */
    Optional<Map<String, Object>> item(BusinessTransactions transactions, UUID organization, UUID datasetId)
            throws Exception {
        return transactions.run(db -> {
            var summary = datasets.findSummary(db, organization, datasetId);
            if (summary.isEmpty()) {
                return Optional.<Map<String, Object>>empty();
            }
            Optional<DatasetProtection> protection = summary.get().dataset().status() == DatasetStatus.PROTECTED
                    ? protections.latest(db, organization, datasetId) : Optional.empty();
            return Optional.of(itemJson(summary.get(), protection.map(
                    p -> protectionJson(p.content().gamma(), QualityReportJson.stored(p.content().qualityReport())))
                    .orElse(null)));
        });
    }

    /** {@code {id, name, version, rows, status, protection}} ; protection vaut null si le jeu n'est pas protégé. */
    static Map<String, Object> itemJson(DatasetSummary summary, Map<String, Object> protection) {
        var body = DatasetResource.json(summary);
        body.put("protection", protection);
        return body;
    }

    /** {@code {gamma, quality}} : seulement ce que le propriétaire a choisi et le rapport sans extrêmes. */
    static Map<String, Object> protectionJson(int gamma, Object quality) {
        var body = new LinkedHashMap<String, Object>();
        body.put("gamma", gamma);
        body.put("quality", QualityReportJson.withoutForbiddenKeys(quality));
        return body;
    }
}
