package tn.supcom.tupletrace.api.distribution;

import tn.supcom.tupletrace.domain.distribution.RegistryEntry;
import tn.supcom.tupletrace.domain.distribution.jdbc.ValidationRepository.SigningKey;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.interfaces.EdECPrivateKey;
import java.util.Arrays;
import java.util.Objects;
import java.util.UUID;
import java.util.function.Supplier;

/**
 * Signe les entrées du registre avec la clé REGISTRY active de l'organisation (Ed25519, SR-INT-05).
 *
 * <pre>
 * message   = "TupleTrace registry v1" 0x00 | organisation (16) | sequence_no (int8) | entry_hash (32)
 * signature = Ed25519(clé privée, message), 64 octets, vérifiée aussitôt avec la clé du certificat
 * </pre>
 * La clé vient de {@code TT_KEY_DIR/<store_alias>.p12} (entrée {@code <store_alias>}), protégé par
 * {@code TT_REGISTRY_KEYSTORE_PASSWORD} ; le mot de passe est lu à l'ouverture puis effacé. La clé n'est
 * jamais journalisée ni affichée.
 */
public final class RegistrySigner {
    static final byte[] LABEL = "TupleTrace registry v1".getBytes(StandardCharsets.US_ASCII);

    private final UUID keyId;
    private final PrivateKey privateKey;
    private final PublicKey publicKey;

    RegistrySigner(UUID keyId, PrivateKey privateKey, PublicKey publicKey) {
        this.keyId = Objects.requireNonNull(keyId);
        this.privateKey = Objects.requireNonNull(privateKey);
        this.publicKey = Objects.requireNonNull(publicKey);
    }

    /** Ouvre la clé REGISTRY {@code key} dans {@code directory}. */
    static RegistrySigner open(Path directory, Supplier<char[]> password, SigningKey key)
            throws IOException, GeneralSecurityException {
        String alias = key.storeAlias();
        if (!alias.matches("[A-Za-z0-9._-]{1,128}") || alias.startsWith(".")) {
            throw new GeneralSecurityException("alias de clé invalide");
        }
        Path file = directory.resolve(alias + ".p12");
        if (!file.getParent().equals(directory)) {
            throw new GeneralSecurityException("alias de clé invalide");
        }
        char[] secret = password.get();
        try {
            var store = KeyStore.getInstance("PKCS12");
            try (var in = Files.newInputStream(file)) {
                store.load(in, secret);
            }
            var privateKey = store.getKey(alias, secret);
            var certificate = store.getCertificate(alias);
            if (!(privateKey instanceof EdECPrivateKey ed) || !"Ed25519".equals(ed.getParams().getName())
                    || certificate == null) {
                throw new GeneralSecurityException("clé REGISTRY Ed25519 attendue");
            }
            return new RegistrySigner(key.keyId(), ed, certificate.getPublicKey());
        } finally {
            Arrays.fill(secret, '\0');
        }
    }

    UUID keyId() {
        return keyId;
    }

    /** Message signé pour une entrée. */
    static byte[] message(RegistryEntry entry) {
        UUID organization = entry.organizationId();
        return ByteBuffer.allocate(LABEL.length + 1 + 16 + 8 + 32)
                .put(LABEL).put((byte) 0)
                .putLong(organization.getMostSignificantBits()).putLong(organization.getLeastSignificantBits())
                .putLong(entry.sequenceNo()).put(entry.entryHash())
                .array();
    }

    /** Signature Ed25519 (64 octets), vérifiée avec la clé publique du certificat avant d'être rendue. */
    byte[] sign(RegistryEntry entry) throws GeneralSecurityException {
        byte[] message = message(entry);
        var signer = Signature.getInstance("Ed25519");
        signer.initSign(privateKey);
        signer.update(message);
        byte[] signature = signer.sign();
        if (signature.length != 64 || !verify(publicKey, entry, signature)) {
            throw new GeneralSecurityException("signature du registre non vérifiable");
        }
        return signature;
    }

    /** Vérifie la signature d'une entrée avec la clé publique du certificat REGISTRY (aussi utilisé par l'enquête). */
    public static boolean verify(PublicKey publicKey, RegistryEntry entry, byte[] signature) throws GeneralSecurityException {
        var verifier = Signature.getInstance("Ed25519");
        verifier.initVerify(publicKey);
        verifier.update(message(entry));
        try {
            return verifier.verify(signature);
        } catch (java.security.SignatureException undecodable) {
            // Octets qui ne forment pas une signature Ed25519 (point hors de la courbe) : signature invalide,
            // jamais une panne (ils peuvent venir d'un fichier ou d'une ligne altérés).
            return false;
        }
    }

    @Override
    public String toString() {
        return "RegistrySigner[" + keyId + ", ****]";
    }
}
