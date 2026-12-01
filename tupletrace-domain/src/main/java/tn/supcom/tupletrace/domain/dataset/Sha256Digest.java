package tn.supcom.tupletrace.domain.dataset;

import java.util.Arrays;
import java.util.HexFormat;
import java.util.Objects;

/**
 * Empreinte SHA-256 (32 octets). Le tableau est copié à l'entrée et à la sortie : personne ne peut
 * modifier l'empreinte d'un objet déjà construit. Égalité par contenu, comparaison en temps constant.
 */
public final class Sha256Digest {
    public static final int LENGTH = 32;

    private final byte[] bytes;

    private Sha256Digest(byte[] bytes) {
        this.bytes = bytes;
    }

    public static Sha256Digest of(byte[] bytes) {
        Objects.requireNonNull(bytes, "empreinte");
        if (bytes.length != LENGTH) {
            throw new IllegalArgumentException("une empreinte SHA-256 fait 32 octets");
        }
        return new Sha256Digest(bytes.clone());
    }

    public byte[] bytes() {
        return bytes.clone();
    }

    public String hex() {
        return HexFormat.of().formatHex(bytes);
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof Sha256Digest digest && java.security.MessageDigest.isEqual(bytes, digest.bytes);
    }

    @Override
    public int hashCode() {
        return Arrays.hashCode(bytes);
    }

    @Override
    public String toString() {
        return "Sha256Digest[" + hex() + "]";
    }
}
