package tn.supcom.tupletrace.qim.engine;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;

/**
 * Mise en forme du sceau chiffré pour la couche SEAL (cahier des charges §6.3) : code de
 * Reed-Solomon de taux 1/2, puis suite de bits.
 *
 * <pre>
 * sceau chiffré   177 octets  (nonce 12 | texte chiffré 149 | étiquette 16)
 * complété à      178 octets, réparti en 2 blocs de 89 octets (octet d -> bloc d mod 2)
 * chaque bloc     RS(178, 89) : 89 octets de contrôle, corrige 2·erreurs + effacements ≤ 89
 * mot codé        356 octets, entrelacés (symbole s du bloc b -> octet 2s + b), soit n = 2 848 bits
 * </pre>
 * L'entrelacement répartit les deux blocs sur toutes les positions : une zone de positions mal
 * couverte pénalise les deux blocs de la même façon.
 *
 * <p>Lecture : chaque position reçoit les votes des lignes qui la portent ; la majorité donne le bit,
 * une égalité ou aucun vote le laisse inconnu. Un octet dont un seul bit est inconnu est un
 * <b>effacement</b> pour Reed-Solomon ; un octet lu entièrement mais faux est une <b>erreur</b>.
 */
public final class SealCodec {
    /** Sceau chiffré : nonce (12) + contenu (149) + étiquette GCM (16). */
    public static final int SEALED_BYTES = SealCipher.NONCE_BYTES + SealCipher.PLAINTEXT_BYTES + SealCipher.TAG_BYTES;
    static final int BLOCKS = 2;
    static final int BLOCK_DATA = 89;
    static final int BLOCK_PARITY = 89;
    public static final int CODED_BYTES = BLOCKS * (BLOCK_DATA + BLOCK_PARITY);
    /** n : nombre de positions de bits du sceau codé. */
    public static final int CODED_BITS = 8 * CODED_BYTES;
    /**
     * Activation du sceau : sur le jeu complet, chaque bloc doit avoir au plus 44 octets effacés, soit
     * la moitié de sa capacité. L'autre moitié reste disponible pour un extrait qui a perdu des lignes
     * ou dont des cellules ont été modifiées.
     */
    public static final int ACTIVATION_MAX_ERASURES = BLOCK_PARITY / 2;

    private static final ReedSolomon CODE = new ReedSolomon(BLOCK_DATA, BLOCK_PARITY);

    private SealCodec() {}

    /** Bits du sceau codé, dans l'ordre des positions 0..n-1. */
    static boolean[] encode(byte[] sealed) {
        if (sealed.length != SEALED_BYTES) {
            throw new IllegalArgumentException("sceau chiffré de " + SEALED_BYTES + " octets attendu");
        }
        byte[] padded = Arrays.copyOf(sealed, BLOCKS * BLOCK_DATA);
        byte[] coded = new byte[CODED_BYTES];
        for (int b = 0; b < BLOCKS; b++) {
            byte[] data = new byte[BLOCK_DATA];
            for (int i = 0; i < BLOCK_DATA; i++) {
                data[i] = padded[i * BLOCKS + b];
            }
            byte[] codeword = CODE.encode(data);
            for (int s = 0; s < codeword.length; s++) {
                coded[s * BLOCKS + b] = codeword[s];
            }
        }
        boolean[] bits = new boolean[CODED_BITS];
        for (int p = 0; p < CODED_BITS; p++) {
            bits[p] = ((coded[p / 8] >> (7 - p % 8)) & 1) == 1;
        }
        return bits;
    }

    /**
     * Pire nombre d'octets effacés par bloc si seules les positions de {@code coverage > 0} sont lues
     * (sans erreur). Sert au test de capacité, sur les cellules réellement marquées du jeu complet.
     */
    static int worstBlockErasures(int[] coverage) {
        int[] erased = new int[BLOCKS];
        for (int byteIndex = 0; byteIndex < CODED_BYTES; byteIndex++) {
            for (int bit = 0; bit < 8; bit++) {
                if (coverage[byteIndex * 8 + bit] == 0) {
                    erased[byteIndex % BLOCKS]++;
                    break;
                }
            }
        }
        return Arrays.stream(erased).max().orElse(0);
    }

    /**
     * Résultat de la lecture.
     *
     * @param sealed            le sceau chiffré reconstruit, ou vide si Reed-Solomon échoue
     * @param positionsCovered  positions avec un bit décidé (majorité stricte)
     * @param erasedBytes       octets effacés, tous blocs confondus
     * @param correctedErrors   octets faux corrigés (0 si échec)
     */
    public record Decoded(Optional<byte[]> sealed, int positionsCovered, int erasedBytes, int correctedErrors) {}

    /** Décode à partir des votes : {@code zeros[p]} et {@code ones[p]} pour chaque position p. */
    public static Decoded decode(int[] zeros, int[] ones) {
        if (zeros.length != CODED_BITS || ones.length != CODED_BITS) {
            throw new IllegalArgumentException("un compteur de votes par position attendu");
        }
        byte[] coded = new byte[CODED_BYTES];
        boolean[] erasedByte = new boolean[CODED_BYTES];
        int covered = 0;
        for (int p = 0; p < CODED_BITS; p++) {
            if (ones[p] > zeros[p]) {
                coded[p / 8] |= (byte) (1 << (7 - p % 8));
                covered++;
            } else if (zeros[p] > ones[p]) {
                covered++;
            } else {
                erasedByte[p / 8] = true;
            }
        }
        int erasedTotal = 0;
        int corrected = 0;
        byte[] padded = new byte[BLOCKS * BLOCK_DATA];
        boolean failed = false;
        for (int b = 0; b < BLOCKS; b++) {
            byte[] codeword = new byte[BLOCK_DATA + BLOCK_PARITY];
            List<Integer> erasures = new ArrayList<>();
            for (int s = 0; s < codeword.length; s++) {
                codeword[s] = coded[s * BLOCKS + b];
                if (erasedByte[s * BLOCKS + b]) {
                    erasures.add(s);
                }
            }
            erasedTotal += erasures.size();
            var decoded = CODE.decode(codeword, erasures.stream().mapToInt(Integer::intValue).toArray());
            if (decoded.isEmpty()) {
                failed = true;
                continue;
            }
            corrected += decoded.get().correctedErrors();
            byte[] data = decoded.get().data();
            for (int i = 0; i < BLOCK_DATA; i++) {
                padded[i * BLOCKS + b] = data[i];
            }
        }
        if (failed || padded[padded.length - 1] != 0) {
            return new Decoded(Optional.empty(), covered, erasedTotal, 0);
        }
        return new Decoded(Optional.of(Arrays.copyOf(padded, SEALED_BYTES)), covered, erasedTotal, corrected);
    }
}
