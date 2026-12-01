package tn.supcom.tupletrace.api.dataset;

import org.junit.jupiter.api.Test;
import tn.supcom.tupletrace.api.dataset.DatasetImportException.Reason;
import tn.supcom.tupletrace.domain.dataset.AttributeRole;
import tn.supcom.tupletrace.domain.dataset.DataType;
import tn.supcom.tupletrace.qim.ingest.CsvFormat;
import tn.supcom.tupletrace.qim.schema.AttributeType;
import tn.supcom.tupletrace.qim.schema.Role;

import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class ImportConfigParserTest {

    private static ImportConfigParser.ImportConfig parse(String json) {
        return ImportConfigParser.parse(json.getBytes(StandardCharsets.UTF_8));
    }

    private static void refused(Reason expected, String json) {
        var refusal = assertThrows(DatasetImportException.class, () -> parse(json), json);
        assertEquals(expected, refusal.reason(), json);
    }

    private static String columns(String columns) {
        return "{\"columns\": [" + columns + "]}";
    }

    private static final String KEY = "{\"name\": \"id\", \"type\": \"INTEGER\", \"role\": \"CLE\"}";

    @Test
    void readsTheDeclaredSchemaForTheDatabaseAndTheEngine() {
        var config = parse(ImportFixtures.SENSOR_CONFIG);
        assertEquals(CsvFormat.COMMA_DOT, config.format());
        var columns = config.definition().attributes();
        assertEquals(3, columns.size());
        assertEquals(1, columns.get(0).attributeId());
        assertEquals(AttributeRole.CLE, columns.get(0).role());
        var temperature = columns.get(2);
        assertEquals(DataType.DECIMAL, temperature.type());
        assertEquals(5, temperature.precision());
        assertEquals(2, temperature.scale());
        assertEquals(new BigDecimal("0.05"), temperature.tolerance());
        assertEquals(new BigDecimal("0.01"), temperature.step());

        var engine = config.qimSchema(UUID.randomUUID()).attributes();
        assertEquals(new AttributeType.DecimalType(5, 2), engine.get(2).type());
        assertEquals(Role.ELIGIBLE, engine.get(2).role());
        assertEquals("sensor_id", engine.get(1).name());
    }

    @Test
    void stepDefaultsToTheResolutionOfTheColumn() {
        var config = parse(columns(KEY + """
                , {"name": "t", "type": "DECIMAL", "precision": 6, "scale": 3, "role": "ELIGIBLE", "tolerance": 0.5}
                , {"name": "n", "type": "INTEGER", "role": "ELIGIBLE", "tolerance": 4}"""));
        assertEquals(new BigDecimal("0.001"), config.definition().attributes().get(1).step());
        assertEquals(BigDecimal.ONE, config.definition().attributes().get(2).step());
        assertEquals(CsvFormat.SEMICOLON_COMMA,
                parse("{\"format\": \"SEMICOLON_COMMA\", \"columns\": [" + KEY + "]}").format());
    }

    @Test
    void refusesUnknownFieldsDuplicatesAndLooseSyntax() {
        String[] invalid = {
                "{\"columns\": [" + KEY + "], \"organization\": \"x\"}",           // champ inconnu (organisation !)
                "{\"columns\": [" + KEY + "], \"columns\": []}",                    // clé en double
                columns("{\"name\": \"id\", \"name\": \"id2\", \"type\": \"INTEGER\", \"role\": \"CLE\"}"),
                columns("{\"name\": \"id\", \"type\": \"INTEGER\", \"role\": \"CLE\", \"pk\": true}"),
                columns(KEY + ","),                                                // virgule finale
                columns(KEY) + " x",                                               // texte après
                "[" + KEY + "]",                                                   // racine non objet
                "{\"columns\": " + KEY + "}",                                      // columns non liste
                "{\"format\": \"TAB\", \"columns\": [" + KEY + "]}",
                columns("{\"name\": \"id\", \"type\": \"integer\", \"role\": \"CLE\"}"), // casse exacte
                columns("{\"name\": 1, \"type\": \"INTEGER\", \"role\": \"CLE\"}"),
                columns(KEY + ", {\"name\": \"t\", \"type\": \"INTEGER\", \"role\": \"ELIGIBLE\", \"tolerance\": 1e2}"),
                columns(KEY + ", {\"name\": \"t\", \"type\": \"INTEGER\", \"role\": \"ELIGIBLE\", \"tolerance\": \"2\"}"),
                columns(KEY + ", {\"name\": \"t\", \"type\": \"INTEGER\", \"role\": \"ELIGIBLE\", \"tolerance\": 01}"),
                columns("{\"name\": \"id\", \"type\": \"DECIMAL\", \"precision\": 5.0, \"scale\": 2, \"role\": \"CLE\"}"),
                columns("{\"name\": \"a\\ud800\", \"type\": \"INTEGER\", \"role\": \"CLE\"}"), // surrogate isolé
                "{\"columns\": [[[[[]]]]]}",                                       // trop profond
                "{\"columns\": [" + KEY + "]",                                     // non terminé
                "",
        };
        for (String json : invalid) {
            refused(Reason.INVALID_CONFIG, json);
        }
    }

    @Test
    void refusesConfigurationsThatBreakTheSchemaRules() {
        String[] invalid = {
                "{\"columns\": []}",                                                // aucune colonne
                columns("{\"name\": \"t\", \"type\": \"INTEGER\", \"role\": \"INTERDIT\"}"), // pas de CLE
                columns(KEY + ", " + KEY),                                          // nom en double
                columns(KEY + ", {\"name\": \"t\", \"type\": \"INTEGER\", \"role\": \"ELIGIBLE\", \"tolerance\": 1, \"step\": 2}"),
                columns(KEY + ", {\"name\": \"t\", \"type\": \"TEXT\", \"role\": \"ELIGIBLE\", \"tolerance\": 1}"),
                columns(KEY + ", {\"name\": \"t\", \"type\": \"INTEGER\", \"role\": \"INTERDIT\", \"tolerance\": 1}"),
                columns(KEY + ", {\"name\": \"t\", \"type\": \"DECIMAL\", \"role\": \"INTERDIT\"}"), // sans précision
                columns(KEY + ", {\"name\": \" t\", \"type\": \"INTEGER\", \"role\": \"INTERDIT\"}"),
                // pas plus fin que la résolution : accepté par la base, refusé par le moteur qim
                columns(KEY + ", {\"name\": \"t\", \"type\": \"DECIMAL\", \"precision\": 5, \"scale\": 1,"
                        + " \"role\": \"ELIGIBLE\", \"tolerance\": 0.5, \"step\": 0.01}"),
        };
        for (String json : invalid) {
            var refusal = assertThrows(DatasetImportException.class,
                    () -> parse(json).qimSchema(UUID.randomUUID()), json);
            assertEquals(Reason.INVALID_SCHEMA, refusal.reason(), json);
        }
    }

    @Test
    void isBoundedInSizeAndEncoding() {
        var tooBig = new byte[ImportConfigParser.MAX_CONFIG_BYTES + 1];
        assertEquals(Reason.TOO_LARGE,
                assertThrows(DatasetImportException.class, () -> ImportConfigParser.parse(tooBig)).reason());
        var notUtf8 = new byte[] {'{', (byte) 0xC3, '}'};
        assertEquals(Reason.INVALID_CONFIG,
                assertThrows(DatasetImportException.class, () -> ImportConfigParser.parse(notUtf8)).reason());
        refused(Reason.INVALID_CONFIG, columns("{\"name\": \"" + "n".repeat(300) + "\", \"type\": \"INTEGER\", \"role\": \"CLE\"}"));
        var many = new StringBuilder(KEY);
        for (int i = 0; i < 64; i++) {
            many.append(", {\"name\": \"c").append(i).append("\", \"type\": \"TEXT\", \"role\": \"INTERDIT\"}");
        }
        refused(Reason.INVALID_CONFIG, columns(many.toString())); // 65 colonnes
    }
}
