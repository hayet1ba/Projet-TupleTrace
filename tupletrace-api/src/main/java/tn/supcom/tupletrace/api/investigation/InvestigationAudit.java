package tn.supcom.tupletrace.api.investigation;

import tn.supcom.tupletrace.security.AccessTokens;

import java.sql.Connection;
import java.sql.SQLException;
import java.util.UUID;

/**
 * Écrit l'événement d'audit d'une enquête (SR-LOG-03), cible = le jeu, dans la transaction fournie :
 * {@code INVESTIGATION_COMPLETED} quand le rapport est remis, {@code ACCESS_DENIED} quand la permission a été
 * retirée pendant l'enquête. En production {@link InvestigationAuditTrail}, une doublure dans les tests
 * unitaires. Aucun rapport n'est rendu si l'écriture de {@code COMPLETED} échoue (échec fermé).
 */
@FunctionalInterface
interface InvestigationAudit {
    enum Outcome { COMPLETED, DENIED }

    void record(Connection db, AccessTokens.Identity who, Outcome outcome, UUID dataset, UUID correlation)
            throws SQLException;
}
