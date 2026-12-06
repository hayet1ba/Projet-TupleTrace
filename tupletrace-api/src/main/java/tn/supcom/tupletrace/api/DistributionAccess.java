package tn.supcom.tupletrace.api;

import tn.supcom.tupletrace.security.AccessTokens;

import java.util.Set;
import java.util.regex.Pattern;

/** HTTP and OAuth authorization. Object ownership and four eyes remain business rules. */
enum DistributionAccess {
    RECIPIENTS("recipients:manage", "GESTIONNAIRE"),
    PREPARE("distributions:prepare", "GESTIONNAIRE"),
    VALIDATE("distributions:validate", "PROPRIETAIRE"),
    DOWNLOAD("copies:download", "DESTINATAIRE");

    static final String VALIDATE_SEGMENT = "/validate";
    private static final String UUID_SEGMENT = "[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}";
    private static final Pattern RECIPIENT = Pattern.compile("/api/recipients/" + UUID_SEGMENT);
    private static final Pattern RECIPIENT_REVOCATION = Pattern.compile("/api/recipients/" + UUID_SEGMENT + "/revoke");
    private static final Pattern DISTRIBUTION = Pattern.compile("/api/distributions/" + UUID_SEGMENT);
    private static final Pattern DOWNLOAD_LINK = Pattern.compile("/api/copies/" + UUID_SEGMENT + "/links");
    private static final Pattern DOWNLOAD_COPY = Pattern.compile("/api/copies/" + UUID_SEGMENT + "/download");
    private static final Set<DistributionAccess> READ_OR_CANCEL = Set.of(PREPARE, VALIDATE);

    final String scope;

    final String statutoryRole;

    DistributionAccess(String scope, String statutoryRole) {
        this.scope = scope;
        this.statutoryRole = statutoryRole;
    }

    static boolean namespace(String path) {
        return namespace(path, "/api/recipients") || namespace(path, "/api/distributions")
                || namespace(path, "/api/copies");
    }

    private static boolean namespace(String path, String root) {
        return path.equals(root) || path.startsWith(root + "/") || path.startsWith(root + ";");
    }

    static Set<DistributionAccess> options(String method, String path) {
        if ("GET".equals(method)) {
            if ("/api/recipients".equals(path) || RECIPIENT.matcher(path).matches()) return Set.of(RECIPIENTS);
            if ("/api/distributions".equals(path) || DISTRIBUTION.matcher(path).matches()) return READ_OR_CANCEL;
            if ("/api/copies".equals(path) || downloadRequest(method, path)) return Set.of(DOWNLOAD);
        }
        if ("POST".equals(method)) {
            if ("/api/recipients".equals(path) || RECIPIENT_REVOCATION.matcher(path).matches()) return Set.of(RECIPIENTS);
            if ("/api/distributions".equals(path)) return Set.of(PREPARE);
            if (distributionAction(path, "/cancel")) return READ_OR_CANCEL;
            if (distributionAction(path, VALIDATE_SEGMENT) || distributionAction(path, "/revoke")) return Set.of(VALIDATE);
            if (DOWNLOAD_LINK.matcher(path).matches()) return Set.of(DOWNLOAD);
        }
        return Set.of();
    }

    private static boolean distributionAction(String path, String action) {
        return path.endsWith(action) && DISTRIBUTION.matcher(path.substring(0, path.length() - action.length())).matches();
    }

    static boolean downloadRequest(String method, String path) {
        return "GET".equals(method) && DOWNLOAD_COPY.matcher(path).matches();
    }

    static DistributionAccess forScope(String scope) {
        for (var option : values()) if (option.scope.equals(scope)) return option;
        return null;
    }

    boolean hasPermission(Set<String> groups) {
        return AuthorizationService.hasPermission(groups, scope);
    }

    boolean permits(Set<String> groups, AccessTokens.Identity identity, String path, java.time.Instant now) {
        boolean recentTotpRequired = this == VALIDATE && (path.endsWith(VALIDATE_SEGMENT) || path.endsWith("/revoke"));
        return groups.contains(statutoryRole) && hasPermission(groups) && (!recentTotpRequired || identity.hasRecentTotp(now));
    }
}
