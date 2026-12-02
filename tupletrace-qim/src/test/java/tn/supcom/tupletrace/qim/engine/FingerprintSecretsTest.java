package tn.supcom.tupletrace.qim.engine;

import org.junit.jupiter.api.Test;
import tn.supcom.tupletrace.qim.TupleTraceEngine;
import tn.supcom.tupletrace.qim.ingest.CsvFormat;
import tn.supcom.tupletrace.qim.ingest.CsvLimits;
import tn.supcom.tupletrace.qim.testing.SyntheticSensors;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Random;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Aucune clé ni sous-clé ne sort du moteur : ni dans un message d'erreur, ni dans un toString, ni
 * sur la sortie standard ou d'erreur (le moteur n'a pas de journal), pendant l'individualisation,
 * un refus et l'identification.
 */
class FingerprintSecretsTest {
    private static final UUID COPY = UUID.fromString("00000000-0000-4000-8000-0000000000d1");
    private static final TupleTraceEngine ENGINE = new TupleTraceEngine(SyntheticSensors.SCHEMA,
            CsvFormat.COMMA_DOT, CsvLimits.DEFAULT, MarkingParameters.DEFAULT);

    @Test
    void noKeyNorSubkeyAppearsInMessagesToStringsOrOutputs() throws Exception {
        var master = new byte[MarkingKey.LENGTH];
        new Random(99).nextBytes(master);
        var dataset = SyntheticSensors.SCHEMA.datasetId();
        int version = SyntheticSensors.SCHEMA.version();

        var texts = new ArrayList<String>();
        var captured = new ByteArrayOutputStream();
        var out = System.out;
        var err = System.err;
        var secrets = new ArrayList<byte[]>();
        try (var key = MarkingKey.of(master); var capture = new PrintStream(captured, true, StandardCharsets.UTF_8)) {
            secrets.add(master.clone());
            secrets.add(key.copySubkey(dataset, version, COPY));
            for (var usage : KeyUsage.values()) {
                secrets.add(key.subkey(usage, dataset, version));
            }
            System.setOut(capture);
            System.setErr(capture);
            try {
                var protectedCopy = new ByteArrayOutputStream();
                var csv = SyntheticSensors.csv(3_000, 12).getBytes(StandardCharsets.UTF_8);
                ENGINE.protect(() -> new ByteArrayInputStream(csv), key, protectedCopy);
                var copy = new ByteArrayOutputStream();
                var individualization = ENGINE.individualize(
                        () -> new ByteArrayInputStream(protectedCopy.toByteArray()), key, COPY, copy);
                texts.add(individualization.toString());
                texts.add(copy.toString(StandardCharsets.UTF_8));

                var refused = assertThrows(MarkingRefusedException.class, () -> ENGINE.individualize(
                        () -> new ByteArrayInputStream(csv), key, COPY, new ByteArrayOutputStream()));
                texts.add(refused.getMessage());
                texts.add(refused.toString());

                var identification = ENGINE.identify(new ByteArrayInputStream(copy.toByteArray()), key, List.of(COPY));
                texts.add(identification.toString());
                texts.add(FingerprintCode.derive(key, SyntheticSensors.SCHEMA, COPY).toString());
                texts.add(key.toString());
            } finally {
                System.setOut(out);
                System.setErr(err);
            }
            texts.add(captured.toString(StandardCharsets.UTF_8));

            key.close();
            var afterClose = assertThrows(IllegalStateException.class,
                    () -> ENGINE.individualize(() -> new ByteArrayInputStream(new byte[0]), key, COPY,
                            new ByteArrayOutputStream()));
            texts.add(afterClose.getMessage());
        }

        var all = String.join("\n", texts).toLowerCase(Locale.ROOT);
        for (var secret : secrets) {
            var hex = HexFormat.of().formatHex(secret);
            assertFalse(all.contains(hex), "clé en hexadécimal");
            assertFalse(all.contains(hex.substring(0, 16)), "fragment de clé en hexadécimal");
            assertFalse(all.contains(Base64.getEncoder().encodeToString(secret).toLowerCase(Locale.ROOT)), "clé en Base64");
        }
        assertTrue(texts.contains("MarkingKey[****]"));
        assertTrue(texts.contains("FingerprintCode[****]"));
    }
}
