package tn.supcom.tupletrace.security.oauth;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;
import java.util.regex.Pattern;

public final class Pkce {
    private static final Pattern VERIFIER = Pattern.compile("[A-Za-z0-9._~-]{43,128}");
    // A 32-byte digest ends with four data bits followed by two zero padding bits.
    private static final Pattern CHALLENGE = Pattern.compile("[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]");

    private Pkce() {}

    static boolean validVerifier(String value) {
        return value != null && VERIFIER.matcher(value).matches();
    }

    public static boolean validChallenge(String value) {
        return value != null && CHALLENGE.matcher(value).matches();
    }

    public static String challenge(String verifier) {
        if (!validVerifier(verifier)) throw OAuthError.INVALID_REQUEST.failure();
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
        } catch (NoSuchAlgorithmException impossible) {
            throw new IllegalStateException("SHA-256 unavailable", impossible);
        }
    }

    public static boolean matches(String verifier, String storedChallenge) {
        return validVerifier(verifier) && validChallenge(storedChallenge)
                && MessageDigest.isEqual(challenge(verifier).getBytes(StandardCharsets.US_ASCII),
                        storedChallenge.getBytes(StandardCharsets.US_ASCII));
    }
}
