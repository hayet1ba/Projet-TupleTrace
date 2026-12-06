package tn.supcom.tupletrace.api.distribution;

import tn.supcom.tupletrace.api.AuditTrail;
import tn.supcom.tupletrace.api.dataset.BusinessTransactions;
import tn.supcom.tupletrace.api.distribution.DistributionException.Reason;
import tn.supcom.tupletrace.domain.distribution.Distribution;
import tn.supcom.tupletrace.domain.distribution.NewDistribution;
import tn.supcom.tupletrace.domain.distribution.PlannedRecipient;
import tn.supcom.tupletrace.security.AccessTokens;

import java.io.InputStream;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;

/**
 * Préparation, annulation et lecture des distributions (BF-FP-02). La version distribuée est toujours
 * la dernière version PROTECTED du jeu, jamais l'original (SR-CON-02). Une distribution d'une autre
 * organisation est introuvable (404). La validation et la révocation viendront avec le lot 3b-2.
 */
public final class DistributionPreparationService {
    private static final Set<String> RECIPIENT_REFUSED = Set.of("42501", "23503", "23514");

    /** Une distribution avec ses destinataires prévus et leurs quotas. */
    public record Detail(Distribution distribution, List<PlannedRecipient> recipients) {
        public Detail {
            Objects.requireNonNull(distribution, "distribution");
            recipients = List.copyOf(recipients);
        }
    }

    private final DistributionStore store;

    DistributionPreparationService(DistributionStore store) {
        this.store = Objects.requireNonNull(store);
    }

    public static DistributionPreparationService create() {
        return new DistributionPreparationService(new DistributionStore.Jdbc());
    }

    /** Crée une distribution PENDING et audite {@code DISTRIBUTION_PREPARED}, dans la même transaction. */
    public Detail prepare(BusinessTransactions transactions, AccessTokens.Identity who, UUID correlation,
                          String contentType, InputStream body) {
        RecipientService.requireIdentity(who, correlation);
        var request = DistributionRequests.PreparationRequest.read(contentType, body);
        UUID organization = who.organization();
        return Operations.run(transactions, "préparation d'une distribution", db -> {
            var target = store.target(db, organization, request.datasetId())
                    .orElseThrow(() -> new DistributionException(Reason.NOT_FOUND, "jeu absent de l'organisation"));
            if (target.protectedVersionId() == null) {
                throw new DistributionException(Reason.CONFLICT, "jeu non protégé");
            }
            var distribution = new NewDistribution(UUID.randomUUID(), organization, target.datasetId(),
                    target.protectedVersionId(), who.subject(), request.recipients());
            try {
                store.insertDistribution(db, distribution);
            } catch (SQLException refused) {
                // Le préparateur n'est plus GESTIONNAIRE actif en base (rôle retiré depuis le jeton).
                throw Operations.refusal(refused, Set.of("42501"), Reason.FORBIDDEN, "préparateur refusé");
            }
            try {
                store.insertPlannedRecipients(db, distribution);
            } catch (SQLException refused) {
                // Destinataire inconnu, d'une autre organisation, révoqué, expiré, compte inactif, ou plus
                // de 30 destinataires distincts pour ce jeu : même réponse.
                throw Operations.refusal(refused, RECIPIENT_REFUSED, Reason.UNPROCESSABLE, "destinataire refusé");
            }
            store.audit(db, who, AuditTrail.Event.DISTRIBUTION_PREPARED, distribution.id(), correlation);
            return detail(db, organization, distribution.id());
        });
    }

    public List<Distribution> list(BusinessTransactions transactions, AccessTokens.Identity who) {
        RecipientService.requireIdentity(who);
        return Operations.run(transactions, "liste des distributions",
                db -> store.distributions(db, who.organization()));
    }

    public Detail get(BusinessTransactions transactions, AccessTokens.Identity who, UUID distributionId) {
        RecipientService.requireIdentity(who);
        Objects.requireNonNull(distributionId, "distribution");
        return Operations.run(transactions, "lecture d'une distribution",
                db -> detail(db, who.organization(), distributionId));
    }

    /**
     * Annule une distribution PENDING (PENDING -> FAILED, motif CANCELLED) et audite
     * {@code DISTRIBUTION_FAILED}, dans la même transaction. Déjà validée, échouée ou révoquée : 409.
     */
    public Detail cancel(BusinessTransactions transactions, AccessTokens.Identity who, UUID correlation,
                         UUID distributionId) {
        return cancel(transactions, who, correlation, distributionId, id -> false);
    }

    /**
     * Même annulation, refusée (409) si une validation de cette distribution est en cours. L'ordre compte :
     * d'abord la distribution, lue filtrée par l'organisation (absente ou d'une autre organisation : 404),
     * ensuite seulement la validation en cours. Interroger le suivi des validations en premier laisserait
     * un utilisateur d'une autre organisation distinguer un 409 d'un 404 (anti-IDOR).
     */
    Detail cancel(BusinessTransactions transactions, AccessTokens.Identity who, UUID correlation,
                  UUID distributionId, java.util.function.Predicate<UUID> validationRunning) {
        RecipientService.requireIdentity(who, correlation);
        Objects.requireNonNull(distributionId, "distribution");
        Objects.requireNonNull(validationRunning, "suivi des validations");
        UUID organization = who.organization();
        return Operations.run(transactions, "annulation d'une distribution", db -> {
            if (store.distribution(db, organization, distributionId).isEmpty()) {
                throw new DistributionException(Reason.NOT_FOUND, "distribution absente");
            }
            if (validationRunning.test(distributionId)) {
                throw new DistributionException(Reason.CONFLICT, "validation en cours");
            }
            boolean cancelled;
            try {
                cancelled = store.cancel(db, organization, distributionId, who.subject());
            } catch (SQLException refused) {
                throw Operations.refusal(refused, Set.of("42501"), Reason.FORBIDDEN, "annulation refusée");
            }
            if (!cancelled) {
                throw store.distribution(db, organization, distributionId).isPresent()
                        ? new DistributionException(Reason.CONFLICT, "distribution plus PENDING")
                        : new DistributionException(Reason.NOT_FOUND, "distribution absente");
            }
            store.audit(db, who, AuditTrail.Event.DISTRIBUTION_FAILED, distributionId, correlation);
            return detail(db, organization, distributionId);
        });
    }

    private Detail detail(Connection db, UUID organization, UUID distributionId) throws SQLException {
        var distribution = store.distribution(db, organization, distributionId)
                .orElseThrow(() -> new DistributionException(Reason.NOT_FOUND, "distribution absente"));
        return new Detail(distribution, store.plannedRecipients(db, organization, distributionId));
    }
}
