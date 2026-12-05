package tn.supcom.tupletrace.qim.engine;

import tn.supcom.tupletrace.qim.schema.DatasetSchema;

/**
 * Sceau prêt à être inséré : le contenu (149 octets opaques) chiffré par {@link SealCipher}, puis codé
 * par {@link SealCodec}. Ne se construit que par {@link #prepare} : on ne peut pas insérer des bits
 * arbitraires dans la couche SEAL.
 */
public final class SealBits {
    private final boolean[] bits;

    private SealBits(boolean[] bits) {
        this.bits = bits;
    }

    /** Chiffre (nonce aléatoire) puis code le contenu du sceau pour ce jeu et cette clé. */
    public static SealBits prepare(MarkingKey key, DatasetSchema schema, byte[] plaintext) {
        return new SealBits(SealCodec.encode(SealCipher.seal(key, schema, plaintext)));
    }

    boolean[] bits() {
        return bits.clone();
    }

    @Override
    public String toString() {
        return "SealBits[" + bits.length + " bits]";
    }
}
