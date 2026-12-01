package tn.supcom.tupletrace.security.oauth;

import java.util.Locale;

public enum OAuthError {
    INVALID_REQUEST, UNAUTHORIZED_CLIENT, UNSUPPORTED_RESPONSE_TYPE, INVALID_SCOPE,
    ACCESS_DENIED, INVALID_GRANT, UNSUPPORTED_GRANT_TYPE, INVALID_CLIENT;

    public String wireName() {
        return name().toLowerCase(Locale.ROOT);
    }

    Failure failure() {
        return new Failure(this);
    }

    public static final class Failure extends RuntimeException {
        private final OAuthError error;

        private Failure(OAuthError error) {
            super(error.wireName());
            this.error = error;
        }

        public OAuthError error() {
            return error;
        }
    }
}
