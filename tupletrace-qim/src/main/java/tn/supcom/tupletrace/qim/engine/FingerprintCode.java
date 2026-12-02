package tn.supcom.tupletrace.qim.engine;

import tn.supcom.tupletrace.qim.schema.DatasetSchema;

import java.nio.charset.StandardCharsets;
import java.util.Objects;
import java.util.UUID;

/**
 * Code d'empreinte d'une copie (cahier des charges §6.2) : les 64 premiers bits de HMAC(Ki, "fp"),
 * avec Ki = HKDF(Km, "fp" ‖ id_jeu ‖ version ‖ id_copie). Ki est effacée dès que le code est calculé ;
 * le code lui-même n'est ni stocké ni affiché ({@link #toString()} le masque) : il se recalcule à
 * partir de Km et de l'id de la copie, lors de l'individualisation comme de l'identification.
 *
 * <p>Le bit d'indice j (0 ≤ j < 64) est le j-ième bit en partant du bit de poids fort.
 */
public final class FingerprintCode {
    /** Longueur du code, en bits. */
    public static final int LENGTH = 64;
    private static final byte[] MESSAGE = "fp".getBytes(StandardCharsets.US_ASCII);

    private final long bits;

    private FingerprintCode(long bits) {
        this.bits = bits;
    }

    /** Code de la copie {@code copyId} du jeu décrit par {@code schema} (id_jeu et schema_version). */
    public static FingerprintCode derive(MarkingKey key, DatasetSchema schema, UUID copyId) {
        Objects.requireNonNull(key, "clé");
        Objects.requireNonNull(schema, "schéma");
        Objects.requireNonNull(copyId, "id_copie");
        // KeyedPrf efface la sous-clé Ki dès qu'il l'a chargée.
        var prf = new KeyedPrf(key.copySubkey(schema.datasetId(), schema.version(), copyId));
        return new FingerprintCode(prf.first64(MESSAGE));
    }

    /** Bit d'indice {@code position}, 0 ou 1. */
    public int bit(int position) {
        Objects.checkIndex(position, LENGTH);
        return (int) ((bits >>> (LENGTH - 1 - position)) & 1L);
    }

    /** Nombre de positions où les deux codes diffèrent (distance de Hamming). */
    public int distance(FingerprintCode other) {
        return Long.bitCount(bits ^ other.bits);
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof FingerprintCode code && code.bits == bits;
    }

    @Override
    public int hashCode() {
        return Long.hashCode(bits);
    }

    @Override
    public String toString() {
        return "FingerprintCode[****]";
    }
}
