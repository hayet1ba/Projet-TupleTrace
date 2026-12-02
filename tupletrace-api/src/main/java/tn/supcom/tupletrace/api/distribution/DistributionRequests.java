package tn.supcom.tupletrace.api.distribution;

import tn.supcom.tupletrace.api.distribution.DistributionException.Reason;
import tn.supcom.tupletrace.domain.distribution.NewDistribution;
import tn.supcom.tupletrace.domain.distribution.NewDownloadLink;
import tn.supcom.tupletrace.domain.distribution.NewRecipient;

import java.io.InputStream;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;

/** Corps des requêtes de création : un destinataire, une distribution, un lien de téléchargement. */
final class DistributionRequests {
    static final int MAX_RECIPIENT_BODY = 4 * 1024;
    static final int MAX_DISTRIBUTION_BODY = 8 * 1024;
    static final int MAX_LINK_BODY = 1024;
    /** Validité maximale d'un profil : 10 ans (borne de saisie ; la base exige seulement une date future). */
    static final Duration MAX_VALIDITY = Duration.ofDays(3_650);

    private DistributionRequests() {}

    /**
     * {@code {"userId": "<uuid>", "purpose": "...", "validUntil": "2027-01-31T23:59:59Z"}}.
     *
     * @param userId     compte DESTINATAIRE de la même organisation (vérifié par la base)
     * @param purpose    finalité : 1 à 500 caractères, sans caractère de contrôle
     * @param validUntil fin de validité : dans le futur, à 10 ans au plus
     */
    record RecipientRequest(UUID userId, String purpose, Instant validUntil) {
        static RecipientRequest read(String contentType, InputStream body, Instant now) {
            var object = JsonRequests.object(contentType, body, MAX_RECIPIENT_BODY, NewRecipient.MAX_PURPOSE_LENGTH);
            var fields = Set.of("userId", "purpose", "validUntil");
            JsonRequests.fields(object, fields, fields, "destinataire");
            UUID userId = JsonRequests.uuid(object, "userId");
            String purpose = JsonRequests.string(object, "purpose");
            Instant validUntil = JsonRequests.instant(object, "validUntil");
            try {
                NewRecipient.requireValidPurpose(purpose);
            } catch (IllegalArgumentException invalid) {
                throw new DistributionException(Reason.UNPROCESSABLE, "finalité refusée");
            }
            if (!validUntil.isAfter(now) || validUntil.isAfter(now.plus(MAX_VALIDITY))) {
                throw new DistributionException(Reason.UNPROCESSABLE, "validité hors bornes");
            }
            return new RecipientRequest(userId, purpose, validUntil);
        }
    }

    /**
     * {@code {"datasetId": "<uuid>", "recipients": [{"recipientId": "<uuid>", "quota": 3}, ...]}} : 1 à 30
     * destinataires distincts, quota de 1 à 10 téléchargements par copie.
     */
    record PreparationRequest(UUID datasetId, List<NewDistribution.Plan> recipients) {
        static PreparationRequest read(String contentType, InputStream body) {
            var object = JsonRequests.object(contentType, body, MAX_DISTRIBUTION_BODY, 64);
            var fields = Set.of("datasetId", "recipients");
            JsonRequests.fields(object, fields, fields, "distribution");
            UUID datasetId = JsonRequests.uuid(object, "datasetId");
            var list = JsonRequests.asList(object.get("recipients"), "recipients");
            if (list.isEmpty() || list.size() > NewDistribution.MAX_RECIPIENTS) {
                throw new DistributionException(Reason.INVALID_REQUEST,
                        "de 1 à " + NewDistribution.MAX_RECIPIENTS + " destinataires");
            }
            var plans = new ArrayList<NewDistribution.Plan>(list.size());
            var seen = new HashSet<UUID>();
            for (var item : list) {
                var entry = JsonRequests.asObject(item, "destinataire prévu");
                var entryFields = Set.of("recipientId", "quota");
                JsonRequests.fields(entry, entryFields, entryFields, "destinataire prévu");
                UUID recipientId = JsonRequests.uuid(entry, "recipientId");
                int quota = JsonRequests.integer(entry, "quota");
                if (!seen.add(recipientId)) {
                    throw new DistributionException(Reason.INVALID_REQUEST, "destinataire en double");
                }
                if (quota < NewDistribution.MIN_QUOTA || quota > NewDistribution.MAX_QUOTA) {
                    throw new DistributionException(Reason.UNPROCESSABLE, "quota hors de [1, 10]");
                }
                plans.add(new NewDistribution.Plan(recipientId, quota));
            }
            return new PreparationRequest(datasetId, List.copyOf(plans));
        }
    }

    /**
     * {@code {"maxUses": 1, "ttlMinutes": 60}} : 1 à 10 usages, 1 à 1 440 minutes (24 h au plus,
     * SR-AUT-06). La base vérifie en plus que le lien tient dans le quota restant de la copie.
     */
    record LinkRequest(int maxUses, int ttlMinutes) {
        static LinkRequest read(String contentType, InputStream body) {
            var object = JsonRequests.object(contentType, body, MAX_LINK_BODY, 16);
            var fields = Set.of("maxUses", "ttlMinutes");
            JsonRequests.fields(object, fields, fields, "lien");
            int maxUses = JsonRequests.integer(object, "maxUses");
            int ttlMinutes = JsonRequests.integer(object, "ttlMinutes");
            if (maxUses < NewDownloadLink.MIN_USES || maxUses > NewDownloadLink.MAX_USES) {
                throw new DistributionException(Reason.UNPROCESSABLE, "usages hors de [1, 10]");
            }
            if (ttlMinutes < NewDownloadLink.MIN_TTL_MINUTES || ttlMinutes > NewDownloadLink.MAX_TTL_MINUTES) {
                throw new DistributionException(Reason.UNPROCESSABLE, "durée de vie hors de [1, 1440] minutes");
            }
            return new LinkRequest(maxUses, ttlMinutes);
        }
    }
}
