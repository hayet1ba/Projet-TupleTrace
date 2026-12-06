package tn.supcom.tupletrace.api.investigation;

import tn.supcom.tupletrace.security.AccessTokens;

import java.sql.Connection;
import java.sql.SQLException;
import java.util.UUID;

/**
 * Écrit l'événement d'audit d'une enquête terminée (SR-LOG-03), cible = le jeu, dans la transaction
 * fournie : {@code INVESTIGATION_COMPLETED} en production ({@link InvestigationAuditTrail}), une doublure dans
 * les tests unitaires. Aucun rapport n'est rendu si cette écriture échoue (échec fermé).
 */
@FunctionalInterface
interface InvestigationAudit {
    void completed(Connection db, AccessTokens.Identity who, UUID dataset, UUID correlation) throws SQLException;
}
