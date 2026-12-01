package tn.supcom.tupletrace.api.dataset;

import org.junit.jupiter.api.Test;
import tn.supcom.tupletrace.api.dataset.DatasetProtectionException.Reason;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.*;

class ProtectionParametersTest {
    private static final String JSON = "application/json";

    private static ProtectionParameters read(String contentType, String body) {
        return ProtectionParameters.read(contentType,
                new ByteArrayInputStream(body.getBytes(StandardCharsets.UTF_8)));
    }

    private static void refused(Reason expected, String contentType, String body) {
        var refusal = assertThrows(DatasetProtectionException.class, () -> read(contentType, body), body);
        assertEquals(expected, refusal.reason(), body);
    }

    @Test
    void anEmptyBodyGivesTheDefaultsWhateverItsType() {
        assertEquals(5, read(null, "").gamma());
        assertEquals(5, read("text/plain", "").gamma());
        assertEquals(5, ProtectionParameters.read(null, null).gamma());
        assertEquals(5, read(JSON, "{}").gamma());
    }

    @Test
    void gammaIsTheOnlySetting() {
        assertEquals(7, read(JSON, "{\"gamma\": 7}").gamma());
        assertEquals(2, read("application/json; charset=utf-8", " {\"gamma\":2} ").gamma());
        assertEquals(20, read("Application/JSON", "{\"gamma\": 20}").gamma());
        assertEquals(7, read(JSON, "{\"gamma\": 7}").marking().gamma());
    }

    @Test
    void outOfRangeIs422() {
        for (var gamma : new String[] {"1", "21", "0", "-5", "999999999"}) {
            refused(Reason.PARAMETERS_OUT_OF_RANGE, JSON, "{\"gamma\": " + gamma + "}");
        }
        assertEquals(422, Reason.PARAMETERS_OUT_OF_RANGE.status());
    }

    @Test
    void anythingElseIs400() {
        for (var body : new String[] {
                "{\"gamma\": 5, \"key\": 1}",        // champ inconnu
                "{\"markingKeyVersion\": 2}",       // la version de clé n'est pas réglable
                "{\"gamma\": 5, \"gamma\": 6}",      // doublon
                "{\"gamma\": \"5\"}", "{\"gamma\": 5.0}", "{\"gamma\": 5e0}", "{\"gamma\": 05}",
                "{\"gamma\": null}", "{\"gamma\": true}", "{\"gamma\": 12345678901}",
                "[5]", "5", "\"gamma\"", "{", "{\"gamma\": 5} x", "   "}) {
            refused(Reason.INVALID_PARAMETERS, JSON, body);
        }
        var notUtf8 = new byte[] {'{', (byte) 0xC3, '}'};
        var refusal = assertThrows(DatasetProtectionException.class,
                () -> ProtectionParameters.read(JSON, new ByteArrayInputStream(notUtf8)));
        assertEquals(Reason.INVALID_PARAMETERS, refusal.reason());
    }

    @Test
    void aNonEmptyBodyMustBeJson() {
        for (var type : new String[] {null, "text/plain", "application/x-www-form-urlencoded",
                "multipart/form-data; boundary=x", "application/jsonx"}) {
            refused(Reason.NOT_JSON, type, "{\"gamma\": 5}");
        }
        assertEquals(415, Reason.NOT_JSON.status());
    }

    @Test
    void theBodyIsBoundedTo1KiB() {
        String padded = "{\"gamma\": 5}" + " ".repeat(ProtectionParameters.MAX_BODY_BYTES - 12);
        assertEquals(ProtectionParameters.MAX_BODY_BYTES, padded.length());
        assertEquals(5, read(JSON, padded).gamma());
        refused(Reason.TOO_LARGE, JSON, padded + " ");
        refused(Reason.TOO_LARGE, "text/plain", "x".repeat(10_000)); // la taille est vérifiée avant le type
        assertEquals(413, Reason.TOO_LARGE.status());

        // Jamais plus de 1 Kio + 1 octet lus, même si le client envoie davantage.
        var endless = new InputStream() {
            long served;

            @Override
            public int read() {
                served++;
                return ' ';
            }
        };
        assertThrows(DatasetProtectionException.class, () -> ProtectionParameters.read(JSON, endless));
        assertEquals(ProtectionParameters.MAX_BODY_BYTES + 1, endless.served);
    }

    @Test
    void anInterruptedBodyIs400() {
        var broken = new InputStream() {
            @Override
            public int read() throws IOException {
                throw new IOException("client parti");
            }
        };
        var refusal = assertThrows(DatasetProtectionException.class, () -> ProtectionParameters.read(JSON, broken));
        assertEquals(Reason.UNREADABLE_BODY, refusal.reason());
        assertEquals(400, refusal.reason().status());
    }
}
