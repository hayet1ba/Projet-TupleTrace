package tn.supcom.tupletrace.security.oauth;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Base64;

/** Independent 256-bit bearer values for authorization codes and browser bindings. */
public final class OAuthSecret {
    private static final SecureRandom RANDOM = new SecureRandom();
    private final String value;

    private OAuthSecret(String value) {
        this.value = value;
    }

    public static OAuthSecret generate() {
        byte[] entropy = new byte[32];
        RANDOM.nextBytes(entropy);
        return new OAuthSecret(Base64.getUrlEncoder().withoutPadding().encodeToString(entropy));
    }

    public static OAuthSecret parse(String value) {
        // Same canonical 32-byte Base64url representation as an S256 challenge.
        if (!Pkce.validChallenge(value)) throw OAuthError.INVALID_GRANT.failure();
        return new OAuthSecret(value);
    }

    public String value() {
        return value;
    }

    byte[] digest() {
        try {
            return MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.US_ASCII));
        } catch (NoSuchAlgorithmException impossible) {
            throw new IllegalStateException("SHA-256 unavailable", impossible);
        }
    }

    @Override public String toString() {
        return "OAuthSecret[redacted]";
    }
}
