package tn.supcom.tupletrace.qim.engine;

import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Random;

import static org.junit.jupiter.api.Assertions.*;

/** Le code correcteur seul : effacements, erreurs, et refus au-delà de la capacité 2e + f ≤ nsym. */
class ReedSolomonTest {
    private static final ReedSolomon CODE = new ReedSolomon(89, 89);

    private static byte[] random(Random random, int length) {
        byte[] bytes = new byte[length];
        random.nextBytes(bytes);
        return bytes;
    }

    private static int[] distinctPositions(Random random, int count, int length) {
        return random.ints(0, length).distinct().limit(count).toArray();
    }

    @Test
    void anUntouchedCodewordDecodesToItsMessage() {
        var data = random(new Random(1), 89);
        var codeword = CODE.encode(data);
        assertEquals(178, codeword.length);
        assertArrayEquals(data, Arrays.copyOf(codeword, 89), "code systématique");
        var decoded = CODE.decode(codeword, new int[0]).orElseThrow();
        assertArrayEquals(data, decoded.data());
        assertEquals(0, decoded.correctedErrors());
    }

    @Test
    void correctsErasuresAndErrorsWithinCapacity() {
        var random = new Random(2);
        for (int trial = 0; trial < 300; trial++) {
            var data = random(random, 89);
            var codeword = CODE.encode(data);
            int erasures = random.nextInt(0, 90);
            int errors = random.nextInt(0, (89 - erasures) / 2 + 1);
            int[] positions = distinctPositions(random, erasures + errors, 178);
            int[] erased = Arrays.copyOf(positions, erasures);
            for (int position : positions) {
                codeword[position] ^= (byte) random.nextInt(1, 256);       // toujours une vraie altération
            }
            var decoded = CODE.decode(codeword, erased);
            assertTrue(decoded.isPresent(), "f=" + erasures + " e=" + errors);
            assertArrayEquals(data, decoded.get().data(), "f=" + erasures + " e=" + errors);
            assertEquals(errors, decoded.get().correctedErrors());
        }
    }

    @Test
    void refusesMoreErasuresThanControlSymbols() {
        var codeword = CODE.encode(random(new Random(3), 89));
        int[] erased = distinctPositions(new Random(4), 90, 178);
        assertTrue(CODE.decode(codeword, erased).isEmpty());
    }

    @Test
    void beyondCapacityItRefusesOrReturnsAnotherCodewordButNeverClaimsTheOriginal() {
        var random = new Random(5);
        int refused = 0;
        for (int trial = 0; trial < 100; trial++) {
            var data = random(random, 89);
            var codeword = CODE.encode(data);
            for (int position : distinctPositions(random, 60, 178)) {    // 2·60 > 89
                codeword[position] ^= (byte) random.nextInt(1, 256);
            }
            var decoded = CODE.decode(codeword, new int[0]);
            if (decoded.isEmpty()) {
                refused++;
            } else {
                assertFalse(Arrays.equals(data, decoded.get().data()));
            }
        }
        assertTrue(refused >= 95, "les fausses corrections sont rares : " + refused + "/100 refus");
    }

    @Test
    void parametersAreChecked() {
        assertThrows(IllegalArgumentException.class, () -> new ReedSolomon(200, 56));
        assertThrows(IllegalArgumentException.class, () -> new ReedSolomon(0, 10));
        assertThrows(IllegalArgumentException.class, () -> CODE.encode(new byte[10]));
        assertThrows(IllegalArgumentException.class, () -> CODE.decode(new byte[10], new int[0]));
        assertThrows(IllegalArgumentException.class, () -> CODE.decode(new byte[178], new int[] {178}));
    }

    @Test
    void fieldArithmeticIsConsistent() {
        for (int a = 1; a < 256; a++) {
            assertEquals(1, ReedSolomon.mul(a, ReedSolomon.inverse(a)));
            assertEquals(a, ReedSolomon.div(ReedSolomon.mul(a, 7), 7));
        }
        assertEquals(0, ReedSolomon.mul(0, 9));
        assertThrows(ArithmeticException.class, () -> ReedSolomon.div(3, 0));
    }
}
