package tn.supcom.tupletrace.qim.engine;

import tn.supcom.tupletrace.qim.schema.DatasetSchema;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Objects;
import java.util.Optional;

/**
 * Chiffrement du sceau (cahier des charges §6.3) : AES-256-GCM avec K_seal = HKDF(Km, "seal-enc",
 * id_jeu, version du schéma), nonce de 96 bits tiré à chaque chiffrement par un générateur sûr
 * (jamais dérivé de id_jeu), étiquette de 128 bits.
 *
 * <pre>
 * sceau chiffré = nonce (12) | AES-GCM(K_seal, nonce, contenu (149), AAD) avec étiquette (16)
 * AAD           = "TupleTrace seal v1" | 0x00 | id_jeu (16) | version du schéma (4)
 * </pre>
 * Le moteur ne connaît pas le contenu : ce sont 149 octets opaques (contenu signé, signature Ed25519
 * et clé publique), préparés et vérifiés par l'appelant. Seul le détenteur de Km (donc de la clé de
 * marquage de la protection) peut lire le sceau : c'est le « droit de déchiffrement » du §6.3.
 *
 * <p>Réutilisation de nonce : K_seal ne change pas si la même version source est protégée deux fois ;
 * deux nonces aléatoires de 96 bits ne coïncident qu'avec une probabilité d'environ 2^-96 par paire,
 * négligeable pour quelques protections d'un même jeu.
 */
public final class SealCipher {
    public static final int PLAINTEXT_BYTES = 149;
    static final int NONCE_BYTES = 12;
    static final int TAG_BYTES = 16;
    private static final byte[] LABEL = "TupleTrace seal v1".getBytes(StandardCharsets.US_ASCII);
    private static final SecureRandom RANDOM = new SecureRandom();

    private SealCipher() {}

    /** Chiffre le contenu du sceau ; rend nonce | texte chiffré | étiquette (177 octets). */
    static byte[] seal(MarkingKey key, DatasetSchema schema, byte[] plaintext) {
        Objects.requireNonNull(plaintext, "contenu du sceau");
        if (plaintext.length != PLAINTEXT_BYTES) {
            throw new IllegalArgumentException("contenu du sceau de " + PLAINTEXT_BYTES + " octets attendu");
        }
        byte[] nonce = new byte[NONCE_BYTES];
        RANDOM.nextBytes(nonce);
        byte[] encrypted = crypt(Cipher.ENCRYPT_MODE, key, schema, nonce, plaintext);
        return ByteBuffer.allocate(NONCE_BYTES + encrypted.length).put(nonce).put(encrypted).array();
    }

    /**
     * Déchiffre et authentifie un sceau reconstruit. Vide si l'étiquette ne correspond pas : autre clé,
     * autre jeu, sceau absent (bits au hasard) ou trop abîmé pour Reed-Solomon.
     */
    public static Optional<byte[]> open(MarkingKey key, DatasetSchema schema, byte[] sealed) {
        Objects.requireNonNull(sealed, "sceau");
        if (sealed.length != SealCodec.SEALED_BYTES) {
            throw new IllegalArgumentException("sceau chiffré de " + SealCodec.SEALED_BYTES + " octets attendu");
        }
        byte[] nonce = Arrays.copyOf(sealed, NONCE_BYTES);
        byte[] body = Arrays.copyOfRange(sealed, NONCE_BYTES, sealed.length);
        try {
            return Optional.of(crypt(Cipher.DECRYPT_MODE, key, schema, nonce, body));
        } catch (BadSeal notAuthentic) {
            return Optional.empty();
        }
    }

    private static byte[] crypt(int mode, MarkingKey key, DatasetSchema schema, byte[] nonce, byte[] input) {
        Objects.requireNonNull(key, "clé");
        Objects.requireNonNull(schema, "schéma");
        byte[] subkey = key.subkey(KeyUsage.SEAL_ENCRYPTION, schema.datasetId(), schema.version());
        try {
            var cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(mode, new SecretKeySpec(subkey, "AES"), new GCMParameterSpec(TAG_BYTES * 8, nonce));
            cipher.updateAAD(aad(schema));
            return cipher.doFinal(input);
        } catch (AEADBadTagException notAuthentic) {
            throw new BadSeal();
        } catch (GeneralSecurityException unavailable) {
            throw new IllegalStateException("AES-GCM indisponible", unavailable);
        } finally {
            Arrays.fill(subkey, (byte) 0);
        }
    }

    static byte[] aad(DatasetSchema schema) {
        var dataset = schema.datasetId();
        return ByteBuffer.allocate(LABEL.length + 1 + 16 + 4).put(LABEL).put((byte) 0)
                .putLong(dataset.getMostSignificantBits()).putLong(dataset.getLeastSignificantBits())
                .putInt(schema.version()).array();
    }

    /** Étiquette GCM incorrecte (interne). */
    private static final class BadSeal extends RuntimeException {
        BadSeal() {
            super(null, null, false, false);
        }
    }
}
