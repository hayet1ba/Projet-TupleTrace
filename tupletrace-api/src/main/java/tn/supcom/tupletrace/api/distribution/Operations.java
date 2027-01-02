package tn.supcom.tupletrace.api.distribution;

import tn.supcom.tupletrace.api.dataset.BusinessTransactions;
import tn.supcom.tupletrace.api.distribution.DistributionException.Reason;

import java.sql.SQLException;
import java.util.Objects;
import java.util.Set;

/** Exécution d'une transaction métier et traduction des refus de la base, commune aux services. */
final class Operations {
    private Operations() {}

    /**
     * Exécute {@code work} dans une transaction ; tout échec qui n'est pas déjà un refus métier devient
     * 503 (base indisponible ou issue inconnue), sans détail vers le client.
     */
    static <T> T run(BusinessTransactions transactions, String what, BusinessTransactions.Work<T> work) {
        Objects.requireNonNull(transactions);
        try {
            return transactions.run(work);
        } catch (BusinessTransactions.Denied denied) {
            throw new DistributionException(Reason.FORBIDDEN, what, denied);
        } catch (DistributionException refused) {
            throw refused;
        } catch (BusinessTransactions.OutcomeUnknownException uncertain) {
            throw new DistributionException(Reason.UNAVAILABLE, "issue de transaction inconnue : " + what, uncertain);
        } catch (Exception unavailable) {
            throw new DistributionException(Reason.UNAVAILABLE, what, unavailable);
        }
    }

    /**
     * Traduit un refus de la base dont le SQLSTATE fait partie de {@code states} en {@code reason} ;
     * relance tout autre échec tel quel (il deviendra 503).
     */
    static DistributionException refusal(SQLException failure, Set<String> states, Reason reason, String detail)
            throws SQLException {
        if (states.contains(failure.getSQLState())) {
            return new DistributionException(reason, detail + " (SQLSTATE " + failure.getSQLState() + ")");
        }
        throw failure;
    }
}
