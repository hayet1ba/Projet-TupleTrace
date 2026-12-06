package tn.supcom.tupletrace.api.investigation;

import tn.supcom.tupletrace.api.AuditTrail;
import tn.supcom.tupletrace.security.AccessTokens;

import java.sql.Connection;
import java.sql.SQLException;
import java.util.Arrays;
import java.util.Optional;
import java.util.UUID;

/**
 * Écrit {@code INVESTIGATION_COMPLETED} dans la chaîne d'audit (SR-LOG-03), cible = le jeu enquêté.
 *
 * <p>Le vocabulaire d'audit appartient à l'IAM ({@link AuditTrail.Event}, Chaima) ; ce lot ne le modifie
 * pas. L'événement est donc cherché par son nom : tant qu'il n'existe pas, l'écriture échoue, l'enquête
 * répond 503 et aucun rapport n'est rendu (échec fermé : jamais d'enquête sans trace d'audit). Dès que
 * l'IAM l'ajoute, l'audit fonctionne sans autre changement ici.
 */
final class InvestigationAuditTrail implements InvestigationAudit {
    static final String EVENT = "INVESTIGATION_COMPLETED";

    /** L'événement, s'il existe déjà dans le vocabulaire de l'IAM. */
    static Optional<AuditTrail.Event> event() {
        return Arrays.stream(AuditTrail.Event.values()).filter(e -> e.name().equals(EVENT)).findFirst();
    }

    @Override
    public void completed(Connection db, AccessTokens.Identity who, UUID dataset, UUID correlation)
            throws SQLException {
        var event = event().orElseThrow(() -> new SQLException(
                "événement d'audit " + EVENT + " absent du vocabulaire de l'IAM"));
        AuditTrail.append(db, who, event, dataset, correlation);
    }
}
