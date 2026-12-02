package tn.supcom.tupletrace.qim.export;

import org.junit.jupiter.api.Test;
import tn.supcom.tupletrace.qim.canonical.CanonicalTuple;
import tn.supcom.tupletrace.qim.canonical.CanonicalValue;
import tn.supcom.tupletrace.qim.canonical.CanonicalValue.*;
import tn.supcom.tupletrace.qim.ingest.CsvFormat;
import tn.supcom.tupletrace.qim.schema.Attribute;
import tn.supcom.tupletrace.qim.schema.AttributeType;
import tn.supcom.tupletrace.qim.schema.DatasetSchema;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.time.LocalDate;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

/** Export des copies sortantes : formules neutralisées, nombres et dates jamais touchés (CA-04). */
class CsvWriterFormulasTest {
    private static final DatasetSchema SCHEMA = new DatasetSchema(UUID.fromString("00000000-0000-4000-8000-00000000000f"), 1,
            List.of(Attribute.key(1, "code", AttributeType.text()),
                    Attribute.forbidden(2, "@label", AttributeType.category()),
                    Attribute.eligible(3, "-delta", AttributeType.decimal(6, 2), new BigDecimal("0.10"), new BigDecimal("0.05")),
                    Attribute.eligible(4, "level", AttributeType.integer(), new BigDecimal("3"), new BigDecimal("3")),
                    Attribute.forbidden(5, "when", AttributeType.date())));

    private static String write(CsvWriter.Formulas formulas, CanonicalTuple... tuples) throws IOException {
        var bytes = new ByteArrayOutputStream();
        var writer = new CsvWriter(bytes, SCHEMA, CsvFormat.COMMA_DOT, formulas);
        writer.writeAll(List.of(tuples));
        writer.flush();
        return bytes.toString(StandardCharsets.UTF_8);
    }

    private static CanonicalTuple tuple(String code, String label, CanonicalValue delta, long level) {
        return CanonicalTuple.of(Map.of(1, new TextValue(code), 2, new CategoryValue(label), 3, delta,
                4, new IntegerValue(level), 5, DateValue.of(LocalDate.of(2026, 12, 2))));
    }

    @Test
    void textualFieldsAndHeadersAreNeutralizedAndQuoted() throws IOException {
        var csv = write(CsvWriter.Formulas.NEUTRALIZE,
                tuple("=cmd|' /C calc'!A0", "+33", new DecimalValue(-1250, 2), -42),
                tuple("'K", "plain", new DecimalValue(5, 2), 7),
                tuple("A\"B", "-", CanonicalValue.nullValue(), Long.MIN_VALUE));
        assertEquals("""
                code,"'@label","'-delta",level,when
                "'=cmd|' /C calc'!A0","'+33",-12.50,-42,2026-12-02
                "''K",plain,0.05,7,2026-12-02
                "A""B","'-",,-9223372036854775808,2026-12-02
                """, csv);
    }

    @Test
    void withoutTheOptionNothingChanges() throws IOException {
        var dangerous = tuple("=1+1", "-x", new DecimalValue(-1, 2), -1);
        var bytes = new ByteArrayOutputStream();
        var writer = new CsvWriter(bytes, SCHEMA, CsvFormat.COMMA_DOT);
        writer.write(dangerous);
        writer.flush();
        assertEquals(write(CsvWriter.Formulas.KEEP, dangerous), bytes.toString(StandardCharsets.UTF_8));
        assertEquals("code,@label,-delta,level,when\n=1+1,-x,-0.01,-1,2026-12-02\n", write(CsvWriter.Formulas.KEEP, dangerous));
    }

    @Test
    void aNewLineIsStillRefused() {
        assertThrows(IllegalArgumentException.class,
                () -> write(CsvWriter.Formulas.NEUTRALIZE, tuple("=a\nb", "x", new DecimalValue(0, 2), 0)));
    }
}
