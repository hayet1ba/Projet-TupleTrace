package tn.supcom.tupletrace.api.dataset;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.interfaces.EdECPrivateKey;
import java.security.interfaces.EdECPublicKey;
import java.util.Arrays;
import java.util.function.Supplier;

/**
 * Ouvre une paire Ed25519 rangée dans {@code <répertoire>/<alias>.p12}, entrée {@code <alias>} : même
 * convention pour les clés REGISTRY, REPORT et SEAL (voir ops/registry, ops/investigation, ops/seal). Le mot de passe est lu à
 * l'ouverture puis effacé ; la clé privée n'est jamais journalisée.
 */
public final class Ed25519Keys {
    private Ed25519Keys() {}

    /** Clé privée et clé publique du certificat. */
    public record Pair(PrivateKey privateKey, PublicKey publicKey) {
        @Override
        public String toString() {
            return "Ed25519Keys.Pair[****]";
        }
    }

    public static Pair open(Path directory, Supplier<char[]> password, String alias)
            throws IOException, GeneralSecurityException {
        char[] secret = requirePassword(password);
        try {
            var store = load(directory, secret, alias);
            var privateKey = store.getKey(alias, secret);
            var certificate = store.getCertificate(alias);
            if (!(privateKey instanceof EdECPrivateKey ed) || !"Ed25519".equals(ed.getParams().getName())
                    || certificate == null || !(certificate.getPublicKey() instanceof EdECPublicKey pub)
                    || !"Ed25519".equals(pub.getParams().getName())) {
                throw new GeneralSecurityException("clé Ed25519 attendue");
            }
            return new Pair(ed, certificate.getPublicKey());
        } finally {
            Arrays.fill(secret, '\0');
        }
    }

    /** Seulement la clé publique du certificat (vérification d'une signature déjà enregistrée). */
    public static PublicKey publicKey(Path directory, Supplier<char[]> password, String alias)
            throws IOException, GeneralSecurityException {
        char[] secret = requirePassword(password);
        java.security.cert.Certificate certificate;
        try {
            certificate = load(directory, secret, alias).getCertificate(alias);
        } finally {
            Arrays.fill(secret, '\0');
        }
        if (certificate == null || !(certificate.getPublicKey() instanceof EdECPublicKey publicKey)
                || !"Ed25519".equals(publicKey.getParams().getName())) {
            throw new GeneralSecurityException("certificat Ed25519 attendu");
        }
        return publicKey;
    }

    private static char[] requirePassword(Supplier<char[]> password) throws GeneralSecurityException {
        char[] secret = password.get();
        if (secret == null || secret.length == 0) throw new GeneralSecurityException("Keystore password required");
        return secret;
    }

    private static KeyStore load(Path directory, char[] secret, String alias)
            throws IOException, GeneralSecurityException {
        if (alias == null || !alias.matches("[A-Za-z0-9._-]{1,128}") || alias.startsWith(".")) {
            throw new GeneralSecurityException("alias de clé invalide");
        }
        Path file = directory.resolve(alias + ".p12");
        if (!directory.equals(file.getParent())) {
            throw new GeneralSecurityException("alias de clé invalide");
        }
        var store = KeyStore.getInstance("PKCS12");
        try (var in = Files.newInputStream(file, LinkOption.NOFOLLOW_LINKS)) {
            store.load(in, secret);
        }
        return store;
    }
}
