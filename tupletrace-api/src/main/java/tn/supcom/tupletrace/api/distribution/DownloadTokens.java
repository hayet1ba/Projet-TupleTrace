package tn.supcom.tupletrace.api.distribution;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.Optional;
import java.util.regex.Pattern;

/**
 * Jetons des liens de téléchargement : 32 octets de SecureRandom, transmis en base64url sans
 * remplissage (43 caractères), seulement dans l'en-tête {@code X-Download-Token}. La base ne garde que
 * le SHA-256 des 32 octets ; le jeton n'est rendu qu'une fois, à la création du lien, et n'est jamais
 * journalisé.
 */
final class DownloadTokens {
    static final int BYTES = 32;
    static final int TEXT_LENGTH = 43;
    private static final Pattern TEXT = Pattern.compile("[A-Za-z0-9_-]{" + TEXT_LENGTH + "}");
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final Base64.Encoder ENCODER = Base64.getUrlEncoder().withoutPadding();

    /** Jeton émis : son texte (rendu une fois) et son SHA-256 (stocké). */
    record Issued(String text, byte[] sha256) {
        @Override
        public String toString() {
            return "DownloadToken[****]";
        }
    }

    private DownloadTokens() {}

    static Issued issue() {
        var raw = new byte[BYTES];
        RANDOM.nextBytes(raw);
        try {
            return new Issued(ENCODER.encodeToString(raw), sha256(raw));
        } finally {
            Arrays.fill(raw, (byte) 0);
        }
    }

    /**
     * SHA-256 du jeton présenté, ou vide s'il est absent ou mal formé : autre longueur, autre
     * alphabet, remplissage, ou écriture non canonique du dernier caractère.
     */
    static Optional<byte[]> hashOf(String text) {
        if (text == null || !TEXT.matcher(text).matches()) {
            return Optional.empty();
        }
        var raw = Base64.getUrlDecoder().decode(text);
        try {
            if (raw.length != BYTES || !ENCODER.encodeToString(raw).equals(text)) {
                return Optional.empty();
            }
            return Optional.of(sha256(raw));
        } finally {
            Arrays.fill(raw, (byte) 0);
        }
    }

    private static byte[] sha256(byte[] raw) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(raw);
        } catch (NoSuchAlgorithmException unavailable) {
            throw new IllegalStateException("SHA-256 indisponible", unavailable);
        }
    }
}
