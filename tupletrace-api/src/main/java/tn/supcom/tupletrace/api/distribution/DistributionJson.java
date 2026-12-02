package tn.supcom.tupletrace.api.distribution;

import tn.supcom.tupletrace.domain.distribution.Distribution;
import tn.supcom.tupletrace.domain.distribution.DistributionState;
import tn.supcom.tupletrace.domain.distribution.PlannedRecipient;
import tn.supcom.tupletrace.domain.distribution.Recipient;
import tn.supcom.tupletrace.domain.distribution.RecipientCopy;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Réponses JSON des routes destinataires et distributions. Aucun champ interne n'en sort : ni
 * organisation, ni version de jeu, ni nom de fichier, ni empreinte, ni version de clé. Les comptes
 * cités (préparateur, validateur, destinataire) sont ceux de l'organisation de l'appelant.
 */
final class DistributionJson {
    private DistributionJson() {}

    /** {@code [{id, datasetName, rowCount, remainingDownloads}]} : les copies du destinataire. */
    static List<Map<String, Object>> copies(List<RecipientCopy> copies) {
        var result = new ArrayList<Map<String, Object>>(copies.size());
        for (var copy : copies) {
            var body = new LinkedHashMap<String, Object>();
            body.put("id", text(copy.id()));
            body.put("datasetName", copy.datasetName());
            body.put("rowCount", copy.rowCount());
            body.put("remainingDownloads", copy.remainingDownloads());
            result.add(body);
        }
        return result;
    }

    /** {@code {id, token, maxUses, expiresAt}} : le jeton n'apparaît que dans cette réponse. */
    static Map<String, Object> link(CopyService.CreatedLink link) {
        var body = new LinkedHashMap<String, Object>();
        body.put("id", text(link.id()));
        body.put("token", link.token());
        body.put("maxUses", link.maxUses());
        body.put("expiresAt", text(link.expiresAt()));
        return body;
    }

    /** {@code {id, userId, email, purpose, validUntil, status, createdAt}}. */
    static Map<String, Object> recipient(Recipient recipient) {
        var body = new LinkedHashMap<String, Object>();
        body.put("id", text(recipient.id()));
        body.put("userId", text(recipient.userId()));
        body.put("email", recipient.email());
        body.put("purpose", recipient.purpose());
        body.put("validUntil", text(recipient.validUntil()));
        body.put("status", recipient.status().name());
        body.put("createdAt", text(recipient.createdAt()));
        return body;
    }

    static List<Map<String, Object>> recipients(List<Recipient> recipients) {
        var body = new ArrayList<Map<String, Object>>(recipients.size());
        recipients.forEach(r -> body.add(recipient(r)));
        return body;
    }

    /**
     * {@code {id, datasetId, datasetName, state, failureCode, recipientCount, preparedBy, preparedAt,
     * validatedBy, validatedAt, endedAt}} ; les champs sans valeur valent null.
     */
    static Map<String, Object> summary(Distribution distribution) {
        var body = new LinkedHashMap<String, Object>();
        body.put("id", text(distribution.id()));
        body.put("datasetId", text(distribution.datasetId()));
        body.put("datasetName", distribution.datasetName());
        body.put("state", distribution.state().name());
        body.put("failureCode", distribution.failureCode());
        body.put("recipientCount", distribution.recipientCount());
        body.put("preparedBy", text(distribution.preparedBy()));
        body.put("preparedAt", text(distribution.preparedAt()));
        body.put("validatedBy", text(distribution.validatedBy()));
        body.put("validatedAt", text(distribution.validatedAt()));
        body.put("endedAt", text(distribution.endedAt()));
        return body;
    }

    static List<Map<String, Object>> summaries(List<Distribution> distributions) {
        var body = new ArrayList<Map<String, Object>>(distributions.size());
        distributions.forEach(d -> body.add(summary(d)));
        return body;
    }

    /** Détail sans validation en cours (préparation, annulation). */
    static Map<String, Object> detail(DistributionPreparationService.Detail detail) {
        return detail(detail, new ValidationTracker.Status(false, null));
    }

    /**
     * Le résumé, plus {@code recipients: [{recipientId, userId, email, quota}]}, plus
     * {@code validation: {running, lastFailure}} pour une distribution PENDING ({@code null} sinon).
     */
    static Map<String, Object> detail(DistributionPreparationService.Detail detail, ValidationTracker.Status status) {
        var body = detailWithoutValidation(detail);
        if (detail.distribution().state() == DistributionState.PENDING) {
            var validation = new LinkedHashMap<String, Object>();
            validation.put("running", status.running());
            validation.put("lastFailure", status.lastFailure());
            body.put("validation", validation);
        } else {
            body.put("validation", null);
        }
        return body;
    }

    private static Map<String, Object> detailWithoutValidation(DistributionPreparationService.Detail detail) {
        var body = summary(detail.distribution());
        var planned = new ArrayList<Map<String, Object>>(detail.recipients().size());
        for (PlannedRecipient recipient : detail.recipients()) {
            var entry = new LinkedHashMap<String, Object>();
            entry.put("recipientId", text(recipient.recipientId()));
            entry.put("userId", text(recipient.userId()));
            entry.put("email", recipient.email());
            entry.put("quota", recipient.quota());
            planned.add(entry);
        }
        body.put("recipients", planned);
        return body;
    }

    private static String text(UUID id) {
        return id == null ? null : id.toString();
    }

    private static String text(Instant instant) {
        return instant == null ? null : instant.toString();
    }
}
