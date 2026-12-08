package tn.supcom.tupletrace.api.dataset;

import tn.supcom.tupletrace.qim.engine.SealCipher;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.time.Instant;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Objects;
import java.util.UUID;

/**
 * Contenu du sceau (cahier des charges §6.3), 149 octets remis au moteur qim qui les chiffre et les cache.
 *
 * <pre>
 * contenu signé (53 octets, gros-boutien) :
 *   version du format       1   (1)
 *   id_jeu                 16   UUID complet
 *   id_propriétaire         8   64 bits de poids fort de l'UUID de l'organisation
 *   SHA-256 de l'original  16   16 premiers octets du SHA-256 de la version ORIGINAL
 *   date                    4   secondes depuis 1970, non signé (jusqu'en 2106)
 *   identifiant de clé      8   64 bits de poids fort du key_id de la clé SEAL
 * signature (64 octets)  = Ed25519(clé SEAL, "TupleTrace seal content v1" | 0x00 | contenu signé)
 * clé publique (32 octets) = clé Ed25519 brute (RFC 8032) de la clé SEAL
 * </pre>
 * Le libellé sépare cette signature de celles du registre et des rapports. La clé publique voyage avec
 * le sceau (vérification autoportée, §6.3) ; elle ne prouve rien seule : le vérificateur la compare au
 * certificat qu'il connaît pour cet identifiant de clé (racine de confiance).
 */
public final class SealContent {
    public static final int FORMAT = 1;
    static final int SIGNED_BYTES = 53;
    static final int SIGNATURE_BYTES = 64;
    static final int PUBLIC_KEY_BYTES = 32;
    static final byte[] LABEL = "TupleTrace seal content v1".getBytes(StandardCharsets.US_ASCII);
    /** En-tête DER fixe d'une clé publique Ed25519 (SubjectPublicKeyInfo, RFC 8410), avant les 32 octets bruts. */
    private static final byte[] ED25519_SPKI_PREFIX = HexFormat.of().parseHex("302a300506032b6570032100");

    /**
     * Champs lus dans un sceau, avant ou après vérification.
     *
     * @param ownerPrefix         64 bits de poids fort de l'UUID de l'organisation
     * @param originalSha256Prefix 16 premiers octets du SHA-256 de l'original
     * @param keyIdPrefix         64 bits de poids fort du key_id de la clé SEAL
     */
    public record Fields(int format, UUID datasetId, long ownerPrefix, byte[] originalSha256Prefix, Instant sealedAt,
                         long keyIdPrefix, byte[] signature, byte[] publicKey) {
        public Fields {
            originalSha256Prefix = originalSha256Prefix.clone();
            signature = signature.clone();
            publicKey = publicKey.clone();
        }

        @Override
        public byte[] originalSha256Prefix() {
            return originalSha256Prefix.clone();
        }

        @Override
        public byte[] signature() {
            return signature.clone();
        }

        @Override
        public byte[] publicKey() {
            return publicKey.clone();
        }

        /** Le propriétaire du sceau est-il cette organisation ? */
        public boolean ownedBy(UUID organization) {
            return ownerPrefix == organization.getMostSignificantBits();
        }

        /** Le sceau désigne-t-il cette clé ? */
        public boolean signedWith(UUID keyId) {
            return keyIdPrefix == keyId.getMostSignificantBits();
        }

        /** Le sceau désigne-t-il cet original ? */
        public boolean sealsOriginal(byte[] sha256) {
            return MessageDigest.isEqual(originalSha256Prefix, Arrays.copyOf(sha256, 16));
        }
    }

    private SealContent() {}

    /** Construit et signe le contenu ; la signature est vérifiée avec la clé publique avant d'être rendue. */
    public static byte[] build(UUID datasetId, UUID organization, byte[] originalSha256, Instant sealedAt, UUID keyId,
                        PrivateKey privateKey, PublicKey publicKey) throws GeneralSecurityException {
        Objects.requireNonNull(datasetId, "jeu");
        Objects.requireNonNull(organization, "organisation");
        Objects.requireNonNull(sealedAt, "date");
        Objects.requireNonNull(keyId, "clé");
        if (originalSha256 == null || originalSha256.length != 32) {
            throw new IllegalArgumentException("SHA-256 de 32 octets attendu");
        }
        long seconds = sealedAt.getEpochSecond();
        if (seconds < 0 || seconds > 0xFFFF_FFFFL) {
            throw new IllegalArgumentException("date hors de la plage du format");
        }
        byte[] signed = ByteBuffer.allocate(SIGNED_BYTES).put((byte) FORMAT)
                .putLong(datasetId.getMostSignificantBits()).putLong(datasetId.getLeastSignificantBits())
                .putLong(organization.getMostSignificantBits())
                .put(originalSha256, 0, 16)
                .putInt((int) seconds)
                .putLong(keyId.getMostSignificantBits())
                .array();
        var signer = Signature.getInstance("Ed25519");
        signer.initSign(privateKey);
        signer.update(message(signed));
        byte[] signature = signer.sign();
        if (signature.length != SIGNATURE_BYTES || !verify(publicKey, signed, signature)) {
            throw new GeneralSecurityException("signature du sceau non vérifiable");
        }
        return ByteBuffer.allocate(SealCipher.PLAINTEXT_BYTES).put(signed).put(signature).put(rawPublicKey(publicKey))
                .array();
    }

    /** Lit les champs d'un contenu de 149 octets (sans vérifier la signature). */
    public static Fields parse(byte[] content) {
        if (content == null || content.length != SealCipher.PLAINTEXT_BYTES) {
            throw new IllegalArgumentException("contenu du sceau de " + SealCipher.PLAINTEXT_BYTES + " octets attendu");
        }
        var in = ByteBuffer.wrap(content);
        int format = in.get() & 0xFF;
        var dataset = new UUID(in.getLong(), in.getLong());
        long owner = in.getLong();
        byte[] sha = new byte[16];
        in.get(sha);
        var date = Instant.ofEpochSecond(Integer.toUnsignedLong(in.getInt()));
        long key = in.getLong();
        byte[] signature = new byte[SIGNATURE_BYTES];
        in.get(signature);
        byte[] publicKey = new byte[PUBLIC_KEY_BYTES];
        in.get(publicKey);
        return new Fields(format, dataset, owner, sha, date, key, signature, publicKey);
    }

    /** La signature du contenu est-elle valide pour cette clé publique (celle du certificat de confiance) ? */
    public static boolean verify(PublicKey publicKey, byte[] content) throws GeneralSecurityException {
        var fields = parse(content);
        return verify(publicKey, Arrays.copyOf(content, SIGNED_BYTES), fields.signature());
    }

    /** La clé publique transportée par le sceau est-elle exactement celle-ci ? */
    public static boolean carries(PublicKey publicKey, byte[] content) {
        return MessageDigest.isEqual(rawPublicKey(publicKey), parse(content).publicKey());
    }

    /** Clé publique transportée par le sceau, utilisable avec {@link #verify} (vérification autoportée). */
    public static PublicKey embeddedKey(byte[] content) throws GeneralSecurityException {
        byte[] spki = ByteBuffer.allocate(ED25519_SPKI_PREFIX.length + PUBLIC_KEY_BYTES).put(ED25519_SPKI_PREFIX)
                .put(parse(content).publicKey()).array();
        return KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(spki));
    }

    private static boolean verify(PublicKey publicKey, byte[] signed, byte[] signature) throws GeneralSecurityException {
        var verifier = Signature.getInstance("Ed25519");
        verifier.initVerify(publicKey);
        verifier.update(message(signed));
        try {
            return verifier.verify(signature);
        } catch (java.security.SignatureException undecodable) {
            // Octets qui ne forment pas une signature Ed25519 (point hors de la courbe) : signature invalide,
            // jamais une panne (ils peuvent venir d'un fichier ou d'une ligne altérés).
            return false;
        }
    }

    private static byte[] message(byte[] signed) {
        return ByteBuffer.allocate(LABEL.length + 1 + signed.length).put(LABEL).put((byte) 0).put(signed).array();
    }

    /** Les 32 octets bruts d'une clé publique Ed25519 (fin de son encodage X.509 de 44 octets). */
    static byte[] rawPublicKey(PublicKey publicKey) {
        byte[] encoded = publicKey.getEncoded();
        boolean ed25519 = "Ed25519".equals(publicKey.getAlgorithm()) || "EdDSA".equals(publicKey.getAlgorithm());
        if (!ed25519 || encoded.length != ED25519_SPKI_PREFIX.length + PUBLIC_KEY_BYTES
                || !Arrays.equals(Arrays.copyOf(encoded, ED25519_SPKI_PREFIX.length), ED25519_SPKI_PREFIX)) {
            throw new IllegalArgumentException("clé publique Ed25519 attendue");
        }
        return Arrays.copyOfRange(encoded, ED25519_SPKI_PREFIX.length, encoded.length);
    }
}
