package tn.supcom.tupletrace.api;

import org.junit.jupiter.api.Test;

import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Lecture seule des règles d'AccountAuthentication (Chaima) qui protègent /api/datasets, pour que
 * le lot d'import échoue si elles changent : rôle insuffisant et scope insuffisant donnent 403
 * avant même d'atteindre DatasetResource. Ce test ne modifie rien ; il est placé dans ce paquetage
 * parce que les deux méthodes y sont réservées.
 */
class DatasetAccessRulesTest {

    @Test
    void onlyAnOwnerReachesTheImportRoute() {
        assertTrue(AccountAuthentication.datasetRoleAllows("/api/datasets", Set.of("PROPRIETAIRE")));
        assertFalse(AccountAuthentication.datasetRoleAllows("/api/datasets", Set.of("AUDITEUR")));
        assertFalse(AccountAuthentication.datasetRoleAllows("/api/datasets", Set.of("DESTINATAIRE")));
        assertFalse(AccountAuthentication.datasetRoleAllows("/api/datasets", Set.of()));
    }

    @Test
    void onlyPostWithTheImportScopeIsOpen() {
        assertTrue(AccountAuthentication.scopeAllows("datasets:import", "POST", "/api/datasets"));
        assertFalse(AccountAuthentication.scopeAllows("datasets:read", "POST", "/api/datasets"));
        assertFalse(AccountAuthentication.scopeAllows(null, "POST", "/api/datasets"), "ancien jeton IAM sans scope");
        assertFalse(AccountAuthentication.scopeAllows("datasets:import", "GET", "/api/datasets"),
                "lecture : dépendance (scope datasets:read à ouvrir par Chaima)");
        assertFalse(AccountAuthentication.scopeAllows("datasets:import", "POST", "/api/datasets/x"));
    }
}
