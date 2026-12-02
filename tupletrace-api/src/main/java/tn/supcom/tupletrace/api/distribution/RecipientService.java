package tn.supcom.tupletrace.api.distribution;

import tn.supcom.tupletrace.api.AuditTrail;
import tn.supcom.tupletrace.api.dataset.BusinessTransactions;
import tn.supcom.tupletrace.api.distribution.DistributionException.Reason;
import tn.supcom.tupletrace.domain.distribution.NewRecipient;
import tn.supcom.tupletrace.domain.distribution.Recipient;
import tn.supcom.tupletrace.security.AccessTokens;

import java.io.InputStream;
import java.sql.SQLException;
import java.time.Clock;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;

/**
 * Profils de destinataires (BF-FP-01) : création, lecture, révocation. L'organisation et l'auteur
 * viennent toujours de l'identité authentifiée ; un profil d'une autre organisation est introuvable
 * (404, comme un profil inexistant). La base revérifie le compte destinataire (actif, rôle DESTINATAIRE,
 * même organisation) et rend la révocation définitive.
 */
public final class RecipientService {
    private static final Set<String> INELIGIBLE = Set.of("42501", "23503", "23514");

    private final DistributionStore store;
    private final Clock clock;

    RecipientService(DistributionStore store, Clock clock) {
        this.store = Objects.requireNonNull(store);
        this.clock = Objects.requireNonNull(clock);
    }

    public static RecipientService create() {
        return new RecipientService(new DistributionStore.Jdbc(), Clock.systemUTC());
    }

    /** Crée un profil ACTIVE et audite {@code RECIPIENT_REGISTERED}, dans la même transaction. */
    public Recipient register(BusinessTransactions transactions, AccessTokens.Identity who, UUID correlation,
                              String contentType, InputStream body) {
        requireIdentity(who, correlation);
        var request = DistributionRequests.RecipientRequest.read(contentType, body, clock.instant());
        var recipient = new NewRecipient(UUID.randomUUID(), who.organization(), request.userId(), request.purpose(),
                request.validUntil(), who.subject());
        return Operations.run(transactions, "création d'un destinataire", db -> {
            try {
                store.insertRecipient(db, recipient);
            } catch (SQLException refused) {
                if ("23505".equals(refused.getSQLState())) {
                    throw new DistributionException(Reason.CONFLICT, "profil déjà actif pour ce compte");
                }
                // Compte inconnu, d'une autre organisation, inactif ou sans rôle DESTINATAIRE : même réponse.
                throw Operations.refusal(refused, INELIGIBLE, Reason.UNPROCESSABLE, "compte non éligible");
            }
            store.audit(db, who, AuditTrail.Event.RECIPIENT_REGISTERED, recipient.id(), correlation);
            return store.recipient(db, who.organization(), recipient.id()).orElseThrow();
        });
    }

    public List<Recipient> list(BusinessTransactions transactions, AccessTokens.Identity who) {
        requireIdentity(who);
        return Operations.run(transactions, "liste des destinataires", db -> store.recipients(db, who.organization()));
    }

    public Recipient get(BusinessTransactions transactions, AccessTokens.Identity who, UUID recipientId) {
        requireIdentity(who);
        return Operations.run(transactions, "lecture d'un destinataire", db -> store.recipient(db, who.organization(),
                recipientId).orElseThrow(() -> new DistributionException(Reason.NOT_FOUND, "destinataire absent")));
    }

    /** Révoque un profil ACTIVE (définitif) et audite {@code RECIPIENT_REVOKED}, dans la même transaction. */
    public Recipient revoke(BusinessTransactions transactions, AccessTokens.Identity who, UUID correlation,
                            UUID recipientId) {
        requireIdentity(who, correlation);
        Objects.requireNonNull(recipientId, "destinataire");
        return Operations.run(transactions, "révocation d'un destinataire", db -> {
            if (!store.revokeRecipient(db, who.organization(), recipientId)) {
                throw store.recipient(db, who.organization(), recipientId).isPresent()
                        ? new DistributionException(Reason.CONFLICT, "destinataire déjà révoqué")
                        : new DistributionException(Reason.NOT_FOUND, "destinataire absent");
            }
            store.audit(db, who, AuditTrail.Event.RECIPIENT_REVOKED, recipientId, correlation);
            return store.recipient(db, who.organization(), recipientId).orElseThrow();
        });
    }

    static void requireIdentity(AccessTokens.Identity who) {
        Objects.requireNonNull(who, "identité");
        Objects.requireNonNull(who.organization(), "organisation");
        Objects.requireNonNull(who.subject(), "acteur");
    }

    static void requireIdentity(AccessTokens.Identity who, UUID correlation) {
        requireIdentity(who);
        Objects.requireNonNull(correlation, "corrélation");
    }
}
