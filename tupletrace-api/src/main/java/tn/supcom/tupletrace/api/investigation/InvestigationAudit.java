package tn.supcom.tupletrace.api.investigation;

import tn.supcom.tupletrace.security.AccessTokens;

import java.sql.Connection;
import java.sql.SQLException;
import java.util.UUID;

/**
 * Écrit l'événement d'audit d'une enquête terminée (SR-LOG-03), cible = le jeu, dans la transaction
 * fournie. Le vocabulaire d'audit appartient à l'IAM (AuditTrail.Event, Chaima) : la ressource branchera
 * ici {@code AuditTrail.append(db, who, Event.INVESTIGATION_COMPLETED, dataset, correlation)} dès que
 * l'événement existera. Aucun rapport n'est rendu si cette écriture échoue (échec fermé).
 */
@FunctionalInterface
interface InvestigationAudit {
    void completed(Connection db, AccessTokens.Identity who, UUID dataset, UUID correlation) throws SQLException;
}
