package tn.supcom.tupletrace.api.investigation;

import tn.supcom.tupletrace.api.AuditTrail;
import tn.supcom.tupletrace.security.AccessTokens;

import java.sql.Connection;
import java.sql.SQLException;
import java.util.UUID;

/**
 * Écrit {@code INVESTIGATION_COMPLETED} dans la chaîne d'audit (SR-LOG-03), cible = le jeu enquêté, dans la
 * transaction fournie. Aucune contrainte SQL ne ferme l'espace de noms {@code INVESTIGATION_} et
 * {@code tt.append_audit_event} n'a pas de liste blanche : la base accepte cet événement sans migration.
 * Si cette écriture échoue, aucun rapport n'est rendu (échec fermé).
 */
final class InvestigationAuditTrail implements InvestigationAudit {
    @Override
    public void completed(Connection db, AccessTokens.Identity who, UUID dataset, UUID correlation)
            throws SQLException {
        AuditTrail.append(db, who, AuditTrail.Event.INVESTIGATION_COMPLETED, dataset, correlation);
    }
}
