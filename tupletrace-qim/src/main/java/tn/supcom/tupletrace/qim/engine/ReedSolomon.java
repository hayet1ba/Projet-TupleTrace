package tn.supcom.tupletrace.qim.engine;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;

/**
 * Code de Reed-Solomon sur GF(2^8) (polynôme primitif x^8+x^4+x^3+x^2+1 = 0x11D, générateur α = 2,
 * racines α^0 … α^(nsym-1)), systématique : le mot de code est le message suivi de {@code nsym}
 * octets de contrôle.
 *
 * <p>Il corrige à la fois des <b>effacements</b> (octets dont on sait qu'ils manquent) et des
 * <b>erreurs</b> (octets faux à un endroit inconnu), tant que 2·erreurs + effacements ≤ nsym. Pour le
 * sceau, un octet est effacé quand au moins un de ses 8 bits n'a reçu aucun vote : c'est le cas
 * courant ; une erreur vient d'une cellule modifiée après coup.
 *
 * <p>Décodage classique : syndromes, syndromes de Forney (qui retirent les effacements connus),
 * Berlekamp-Massey pour le polynôme localisateur des erreurs, recherche de Chien, puis algorithme de
 * Forney pour les amplitudes. Un dernier calcul de syndromes vérifie le résultat : une correction
 * qui ne donne pas un mot de code valide est refusée. Une « fausse correction » reste possible au-delà
 * de la capacité ; le sceau est de toute façon authentifié ensuite (étiquette AES-GCM de 128 bits).
 *
 * <p>Octets traités comme des entiers 0..255. Sans état mutable : une instance peut être partagée.
 */
final class ReedSolomon {
    private static final int[] EXP = new int[512];
    private static final int[] LOG = new int[256];

    static {
        int x = 1;
        for (int i = 0; i < 255; i++) {
            EXP[i] = x;
            LOG[x] = i;
            x <<= 1;
            if ((x & 0x100) != 0) {
                x ^= 0x11D;
            }
        }
        for (int i = 255; i < 512; i++) {
            EXP[i] = EXP[i - 255];
        }
    }

    private final int dataLength;
    private final int nsym;
    private final int[] generator;

    /**
     * @param dataLength k, octets de message
     * @param nsym       octets de contrôle ; k + nsym ≤ 255
     */
    ReedSolomon(int dataLength, int nsym) {
        if (dataLength < 1 || nsym < 1 || dataLength + nsym > 255) {
            throw new IllegalArgumentException("paramètres Reed-Solomon invalides");
        }
        this.dataLength = dataLength;
        this.nsym = nsym;
        int[] g = {1};
        for (int i = 0; i < nsym; i++) {
            g = polyMul(g, new int[] {1, pow(2, i)});
        }
        this.generator = g;
    }

    int length() {
        return dataLength + nsym;
    }

    /** Mot de code : le message, puis le reste de message·x^nsym divisé par le générateur. */
    byte[] encode(byte[] data) {
        if (data.length != dataLength) {
            throw new IllegalArgumentException("longueur de message inattendue");
        }
        int[] out = new int[length()];
        for (int i = 0; i < dataLength; i++) {
            out[i] = data[i] & 0xFF;
        }
        for (int i = 0; i < dataLength; i++) {
            int coef = out[i];
            if (coef != 0) {
                for (int j = 1; j < generator.length; j++) {
                    out[i + j] ^= mul(generator[j], coef);
                }
            }
        }
        for (int i = 0; i < dataLength; i++) {
            out[i] = data[i] & 0xFF;
        }
        return toBytes(out);
    }

    /** Résultat d'un décodage réussi : le message et le nombre d'erreurs corrigées (hors effacements). */
    record Decoded(byte[] data, int correctedErrors) {}

    /**
     * Décode {@code received} (longueur n), dont les indices {@code erasures} sont inconnus.
     *
     * @return vide si le mot ne peut pas être corrigé (trop d'effacements ou d'erreurs)
     */
    Optional<Decoded> decode(byte[] received, int[] erasures) {
        if (received.length != length()) {
            throw new IllegalArgumentException("longueur de mot de code inattendue");
        }
        int[] erased = Arrays.stream(erasures).distinct().sorted().toArray();
        if (erased.length > nsym) {
            return Optional.empty();
        }
        int[] message = new int[received.length];
        for (int i = 0; i < received.length; i++) {
            message[i] = received[i] & 0xFF;
        }
        for (int position : erased) {
            if (position < 0 || position >= message.length) {
                throw new IllegalArgumentException("effacement hors du mot de code");
            }
            message[position] = 0;
        }
        int[] syndromes = syndromes(message);
        if (allZero(syndromes)) {
            return Optional.of(new Decoded(data(message), 0));
        }
        int[] forney = forneySyndromes(syndromes, erased, message.length);
        int[] locator = errorLocator(forney, erased.length);
        if (locator == null) {
            return Optional.empty();
        }
        int errors = locator.length - 1;
        if (2 * errors + erased.length > nsym) {
            return Optional.empty();
        }
        int[] errorPositions = findErrors(reverse(locator), message.length);
        if (errorPositions == null) {
            return Optional.empty();
        }
        int[] all = new int[erased.length + errorPositions.length];
        System.arraycopy(erased, 0, all, 0, erased.length);
        System.arraycopy(errorPositions, 0, all, erased.length, errorPositions.length);
        int[] corrected = correctErrata(message, syndromes, all);
        if (corrected == null || !allZero(syndromes(corrected))) {
            return Optional.empty();
        }
        return Optional.of(new Decoded(data(corrected), errorPositions.length));
    }

    // ------------------------------------------------------------------------------------- décodage

    /** S_i = mot(α^i), i = 0..nsym-1, précédé d'un 0 (convention de l'algorithme de Forney ci-dessous). */
    private int[] syndromes(int[] message) {
        int[] s = new int[nsym + 1];
        for (int i = 0; i < nsym; i++) {
            s[i + 1] = polyEval(message, pow(2, i));
        }
        return s;
    }

    private static int[] forneySyndromes(int[] syndromes, int[] erased, int length) {
        int[] f = Arrays.copyOfRange(syndromes, 1, syndromes.length);
        for (int position : erased) {
            int x = pow(2, length - 1 - position);
            for (int j = 0; j < f.length - 1; j++) {
                f[j] = mul(f[j], x) ^ f[j + 1];
            }
        }
        return f;
    }

    /** Berlekamp-Massey sur les syndromes de Forney : localisateur des seules erreurs. */
    private int[] errorLocator(int[] syndromes, int erasureCount) {
        int[] locator = {1};
        int[] old = {1};
        for (int i = 0; i < nsym - erasureCount; i++) {
            int delta = syndromes[i];
            for (int j = 1; j < locator.length; j++) {
                delta ^= mul(locator[locator.length - 1 - j], syndromes[i - j]);
            }
            old = Arrays.copyOf(old, old.length + 1);
            if (delta != 0) {
                if (old.length > locator.length) {
                    int[] fresh = polyScale(old, delta);
                    old = polyScale(locator, inverse(delta));
                    locator = fresh;
                }
                locator = polyAdd(locator, polyScale(old, delta));
            }
        }
        int start = 0;
        while (start < locator.length && locator[start] == 0) {
            start++;
        }
        return start == locator.length ? null : Arrays.copyOfRange(locator, start, locator.length);
    }

    /** Recherche de Chien : indices (dans le mot) des racines du localisateur. */
    private static int[] findErrors(int[] locator, int length) {
        int expected = locator.length - 1;
        List<Integer> positions = new ArrayList<>();
        for (int i = 0; i < length; i++) {
            if (polyEval(locator, pow(2, i)) == 0) {
                positions.add(length - 1 - i);
            }
        }
        if (positions.size() != expected) {
            return null;
        }
        return positions.stream().mapToInt(Integer::intValue).toArray();
    }

    /** Algorithme de Forney : amplitudes des erreurs et effacements, ajoutées au mot. */
    private static int[] correctErrata(int[] message, int[] syndromes, int[] positions) {
        int[] coefficients = new int[positions.length];
        for (int i = 0; i < positions.length; i++) {
            coefficients[i] = message.length - 1 - positions[i];
        }
        int[] locator = {1};
        for (int c : coefficients) {
            locator = polyMul(locator, polyAdd(new int[] {1}, new int[] {pow(2, c), 0}));
        }
        int[] evaluator = reverse(errorEvaluator(reverse(syndromes), locator, locator.length - 1));
        int[] x = new int[coefficients.length];
        for (int i = 0; i < coefficients.length; i++) {
            x[i] = pow(2, -(255 - coefficients[i]));
        }
        int[] magnitudes = new int[message.length];
        for (int i = 0; i < x.length; i++) {
            int xiInverse = inverse(x[i]);
            int derivative = 1;
            for (int j = 0; j < x.length; j++) {
                if (j != i) {
                    derivative = mul(derivative, 1 ^ mul(xiInverse, x[j]));
                }
            }
            if (derivative == 0) {
                return null;
            }
            int y = mul(x[i], polyEval(reverse(evaluator), xiInverse));
            magnitudes[positions[i]] = div(y, derivative);
        }
        return polyAdd(message, magnitudes);
    }

    private static int[] errorEvaluator(int[] syndromes, int[] locator, int degree) {
        int[] product = polyMul(syndromes, locator);
        int[] divisor = new int[degree + 2];
        divisor[0] = 1;
        int[] remainder = product.clone();
        for (int i = 0; i < product.length - (divisor.length - 1); i++) {
            int coef = remainder[i];
            if (coef != 0) {
                for (int j = 1; j < divisor.length; j++) {
                    if (divisor[j] != 0) {
                        remainder[i + j] ^= mul(divisor[j], coef);
                    }
                }
            }
        }
        return Arrays.copyOfRange(remainder, remainder.length - (divisor.length - 1), remainder.length);
    }

    // ------------------------------------------------------------------------------- arithmétique

    static int mul(int a, int b) {
        return a == 0 || b == 0 ? 0 : EXP[LOG[a] + LOG[b]];
    }

    static int div(int a, int b) {
        if (b == 0) {
            throw new ArithmeticException("division par zéro dans GF(256)");
        }
        return a == 0 ? 0 : EXP[(LOG[a] + 255 - LOG[b]) % 255];
    }

    static int pow(int x, int power) {
        return EXP[Math.floorMod(LOG[x] * power, 255)];
    }

    static int inverse(int x) {
        return EXP[255 - LOG[x]];
    }

    private static int polyEval(int[] poly, int x) {
        int y = poly[0];
        for (int i = 1; i < poly.length; i++) {
            y = mul(y, x) ^ poly[i];
        }
        return y;
    }

    private static int[] polyMul(int[] p, int[] q) {
        int[] r = new int[p.length + q.length - 1];
        for (int j = 0; j < q.length; j++) {
            for (int i = 0; i < p.length; i++) {
                r[i + j] ^= mul(p[i], q[j]);
            }
        }
        return r;
    }

    private static int[] polyAdd(int[] p, int[] q) {
        int[] r = new int[Math.max(p.length, q.length)];
        for (int i = 0; i < p.length; i++) {
            r[i + r.length - p.length] = p[i];
        }
        for (int i = 0; i < q.length; i++) {
            r[i + r.length - q.length] ^= q[i];
        }
        return r;
    }

    private static int[] polyScale(int[] p, int x) {
        int[] r = new int[p.length];
        for (int i = 0; i < p.length; i++) {
            r[i] = mul(p[i], x);
        }
        return r;
    }

    private static int[] reverse(int[] p) {
        int[] r = new int[p.length];
        for (int i = 0; i < p.length; i++) {
            r[i] = p[p.length - 1 - i];
        }
        return r;
    }

    private static boolean allZero(int[] values) {
        for (int v : values) {
            if (v != 0) {
                return false;
            }
        }
        return true;
    }

    private byte[] data(int[] message) {
        byte[] out = new byte[dataLength];
        for (int i = 0; i < dataLength; i++) {
            out[i] = (byte) message[i];
        }
        return out;
    }

    private static byte[] toBytes(int[] values) {
        byte[] out = new byte[values.length];
        for (int i = 0; i < values.length; i++) {
            out[i] = (byte) values[i];
        }
        return out;
    }
}
