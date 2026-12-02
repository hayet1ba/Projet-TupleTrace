package tn.supcom.tupletrace.qim.ingest;

import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Random;

import static org.junit.jupiter.api.Assertions.*;

/** Règle réversible de neutralisation des formules (SR-INT-03). */
class CsvFormulasTest {

    @Test
    void prefixesEveryDangerousStartAndTheApostropheItself() {
        for (var dangerous : List.of("=1+1", "+33 6", "-A12", "@SUM(A1)", "\tx", "\rx", "'quoted")) {
            assertTrue(CsvFormulas.needsPrefix(dangerous), dangerous);
            assertEquals("'" + dangerous, CsvFormulas.neutralize(dangerous));
        }
        for (var harmless : List.of("", "A=1", "note-1", "S17", " =x", "2026-01-01", "é")) {
            assertFalse(CsvFormulas.needsPrefix(harmless), harmless);
            assertSame(harmless, CsvFormulas.neutralize(harmless));
        }
    }

    @Test
    void restoreUndoesNeutralizeForAnyText() {
        var alphabet = "=+-@\t\r'\"aZ0 ,;é".toCharArray();
        var random = new Random(11);
        for (int i = 0; i < 20_000; i++) {
            var text = new StringBuilder();
            for (int length = random.nextInt(6); length > 0; length--) {
                text.append(alphabet[random.nextInt(alphabet.length)]);
            }
            var value = text.toString();
            assertEquals(value, CsvFormulas.restore(CsvFormulas.neutralize(value)), value);
        }
        assertEquals("'x", CsvFormulas.restore("''x"));
        assertEquals("plain", CsvFormulas.restore("plain"));
    }

    @Test
    void neutralizedHeadersAreMatchedOnlyWhenReadingASuspectExtract() {
        assertEquals("-delta", HeaderMapping.suspectKey("'-delta"));
        assertEquals("'tag", HeaderMapping.suspectKey("''tag"));
        assertEquals(HeaderMapping.key("Temperature"), HeaderMapping.suspectKey("Temperature"));
        assertEquals("'-delta", HeaderMapping.key("'-delta"), "l'import strict ne retire rien");
    }
}
