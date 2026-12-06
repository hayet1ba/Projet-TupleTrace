package tn.supcom.tupletrace.security.oauth;

/** Closed vocabulary. Only canonical scope strings enter PostgreSQL and signed tokens. */
public final class OAuthScopes {
    public static final String ORGANIZATIONS_READ = "organizations:read";

    public static final String INVESTIGATIONS_RUN = "investigations:run";

    private OAuthScopes() {}

    static String requested(String value) {
        if (value == null) return null;
        if ("profile mfa:revoke".equals(value)) return "mfa:revoke profile";
        if (!canonical(value) || value.isEmpty()) throw OAuthError.INVALID_SCOPE.failure();
        return value;
    }

    public static boolean canonical(String value) {
        return ORGANIZATIONS_READ.equals(value) || INVESTIGATIONS_RUN.equals(value)
                || "datasets:protect".equals(value) || "iam:admin".equals(value) || "iam:recovery".equals(value) || "datasets:read".equals(value) || "datasets:import".equals(value) || "audit:read".equals(value) || "".equals(value) || "profile".equals(value) || "mfa:revoke".equals(value)
                || "mfa:revoke profile".equals(value)
                || "recipients:manage".equals(value) || "distributions:prepare".equals(value)
                || "distributions:validate".equals(value) || "copies:download".equals(value);
    }

    public static boolean profile(String value) {
        return "profile".equals(value) || "mfa:revoke profile".equals(value);
    }

    public static boolean revokeFactor(String value) {
        return "mfa:revoke".equals(value) || "mfa:revoke profile".equals(value);
    }
}
