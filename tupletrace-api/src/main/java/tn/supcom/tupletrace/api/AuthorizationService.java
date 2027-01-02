package tn.supcom.tupletrace.api;

import java.sql.Connection;
import java.sql.SQLException;
import java.time.Instant;
import java.util.Set;
import java.util.UUID;
import tn.supcom.tupletrace.security.AccessTokens;
import tn.supcom.tupletrace.security.TotpFactor;
import tn.supcom.tupletrace.security.oauth.OAuthScopes;

/** Request-local policy decisions. Callers establish the signed identity before admission. */
public final class AuthorizationService {
    static final String PREFIX = "perm:";
    private AuthorizationService() {}

    static boolean hasPermission(Set<String> groups, String permission) {
        return permission != null && groups.contains(PREFIX + permission);
    }

    static boolean canGrant(Connection db, UUID subject, UUID organization, String scope, TotpFactor.Proof proof)
            throws SQLException {
        boolean organizationRead = OAuthScopes.ORGANIZATIONS_READ.equals(scope);
        if (organizationRead && (proof == null || proof.recovered())) return false;
        var distribution = DistributionAccess.forScope(scope);
        String role = OAuthScopes.INVESTIGATIONS_RUN.equals(scope) ? "ENQUETEUR"
                : distribution == null ? null : distribution.statutoryRole;
        if (!organizationRead && role == null) return true;
        return lockPermission(db, subject, organization, scope, role);
    }

    /** Only for identities verified by AccountAuthentication. Check V22 after any lock wait. */
    public static boolean currentBusinessAccess(Connection db, AccessTokens.Identity who) throws SQLException {
        String scope = who.oauthScope();
        if (scope == null || who.organization() == null || who.subject() == null) return false;
        var operation = DistributionAccess.forScope(scope);
        if (operation == null && (!Set.of("datasets:read", "datasets:import", "datasets:protect").contains(scope)
                || who.proof() == null)) return false;
        if (who.proof() != null && who.proof().recovered()) return false;
        return lockPermission(db, who.subject(), who.organization(), scope,
                operation == null ? null : operation.statutoryRole) && AccessTokens.isCurrent(db, who);
    }

    private static boolean lockPermission(Connection db, UUID subject, UUID organization, String scope,
                                          String role) throws SQLException {
        String sql = role == null ? "SELECT tt.rbac_allowed(?,?,?)" : """
                SELECT tt.rbac_allowed(?,?,?) AND EXISTS (
                    SELECT FROM tt.role_assignment WHERE user_id=? AND organization_id=? AND role_name=?)
                """;
        try (var query = db.prepareStatement(sql)) {
            query.setObject(1, subject);
            query.setObject(2, organization);
            query.setString(3, scope);
            if (role != null) {
                query.setObject(4, subject);
                query.setObject(5, organization);
                query.setString(6, role);
            }
            try (var rows = query.executeQuery()) {
                return rows.next() && rows.getBoolean(1);
            }
        }
    }

    static boolean allows(AccessTokens.Identity token, AccountDirectory.Membership member,
                          String method, String path, Instant now) {
        if (member == null || !member.user().equals(token.subject())
                || !member.organization().equals(token.organization())
                || !AccountAuthentication.scopeAllows(token.oauthScope(), method, path)) return false;
        var groups = member.groups();
        if (AccountAuthentication.isInvestigationRun(method, path))
            return groups.contains("ENQUETEUR") && hasPermission(groups, OAuthScopes.INVESTIGATIONS_RUN);
        // Delegating a previously privileged operation must not downgrade its factor assurance.
        boolean strong = token.proof() != null && !token.proof().recovered();
        if ((AccountAuthentication.datasetNamespace(path) || path.equals("/api/audit")
                || path.equals("/api/private") || path.startsWith("/api/organizations/")
                || ("distributions:validate".equals(token.oauthScope()) && !path.endsWith("/cancel"))) && !strong) return false;
        if (AccountAuthentication.datasetNamespace(path))
            return hasPermission(groups, AccountAuthentication.datasetScope(method, path));
        if (path.equals("/api/private")) return hasPermission(groups, "private:read");
        if (path.startsWith("/api/organizations/")) return OrganizationScopeFilter.isOrganizationRead(method, path)
                && hasPermission(groups, OAuthScopes.ORGANIZATIONS_READ);
        if (path.equals("/api/audit")) return hasPermission(groups, "audit:read");
        if (path.startsWith("/api/iam/admin/"))
            return groups.contains("ADMINISTRATEUR") && hasPermission(groups, "iam:admin") && token.hasRecentTotp(now);
        if (DistributionAccess.namespace(path)) {
            var operation = DistributionAccess.forScope(token.oauthScope());
            return operation != null && operation.permits(groups, token, path, now);
        }
        return switch (path) {
            case "/api/auth/me", "/api/auth/logout", "/api/auth/factor/revoke", "/api/iam/recovery" -> true;
            default -> false;
        };
    }
}
