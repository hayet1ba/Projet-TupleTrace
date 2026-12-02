package tn.supcom.tupletrace.api.distribution;

import org.junit.jupiter.api.Test;
import tn.supcom.tupletrace.api.distribution.DistributionException.Reason;
import tn.supcom.tupletrace.api.distribution.DistributionRequests.PreparationRequest;
import tn.supcom.tupletrace.api.distribution.DistributionRequests.RecipientRequest;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class DistributionRequestsTest {
    private static final String JSON = "application/json";
    private static final Instant NOW = Instant.parse("2026-12-02T10:00:00Z");
    private final UUID user = UUID.randomUUID();

    private static InputStream body(String text) {
        return new ByteArrayInputStream(text.getBytes(StandardCharsets.UTF_8));
    }

    private static RecipientRequest recipient(String contentType, String json) {
        return RecipientRequest.read(contentType, body(json), NOW);
    }

    private String recipientJson(String userId, String purpose, String validUntil) {
        return "{\"userId\": " + userId + ", \"purpose\": " + purpose + ", \"validUntil\": " + validUntil + "}";
    }

    private void refusedRecipient(Reason expected, String contentType, String json) {
        var refusal = assertThrows(DistributionException.class, () -> recipient(contentType, json), json);
        assertEquals(expected, refusal.reason(), json);
    }

    @Test
    void readsARecipientProfile() {
        var request = recipient("application/json; charset=utf-8",
                recipientJson("\"" + user + "\"", "\"Étude de calibration\"", "\"2027-01-31T23:59:59Z\""));
        assertEquals(user, request.userId());
        assertEquals("Étude de calibration", request.purpose());
        assertEquals(Instant.parse("2027-01-31T23:59:59Z"), request.validUntil());
        // Une finalité de 500 caractères passe (le JSON strict borne ici les chaînes à 500).
        String longest = "\"" + "x".repeat(500) + "\"";
        assertEquals(500, recipient(JSON, recipientJson("\"" + user + "\"", longest, "\"2027-01-01T00:00:00Z\""))
                .purpose().length());
    }

    @Test
    void refusesMalformedRecipientRequestsWith400() {
        String id = "\"" + user + "\"";
        String until = "\"2027-01-01T00:00:00Z\"";
        for (var json : new String[] {
                recipientJson(id, "\"x\"", until).replace("}", ", \"organizationId\": " + id + "}"), // champ inconnu
                "{\"userId\": " + id + ", \"purpose\": \"x\"}",                                       // champ manquant
                recipientJson("\"1-1-1-1-1\"", "\"x\"", until),                                       // UUID non canonique
                recipientJson("42", "\"x\"", until),
                recipientJson(id, "7", until),
                recipientJson(id, "\"x\"", "\"2027-01-01\""),                                         // sans heure ni fuseau
                recipientJson(id, "\"x\"", "\"demain\""),
                recipientJson(id, "\"" + "x".repeat(501) + "\"", until),                               // plus de 500
                "[" + id + "]", "{", "{\"userId\": " + id + ", \"userId\": " + id + "}", "   "}) {
            refusedRecipient(Reason.INVALID_REQUEST, JSON, json);
        }
        var notUtf8 = new byte[] {'{', (byte) 0xC3, '}'};
        assertEquals(Reason.INVALID_REQUEST, assertThrows(DistributionException.class,
                () -> RecipientRequest.read(JSON, new ByteArrayInputStream(notUtf8), NOW)).reason());
        assertEquals(Reason.INVALID_REQUEST, assertThrows(DistributionException.class,
                () -> RecipientRequest.read(null, body(""), NOW)).reason(), "corps vide");
    }

    @Test
    void refusesRecipientRequestsThatBreakTheRulesWith422() {
        String id = "\"" + user + "\"";
        refusedRecipient(Reason.UNPROCESSABLE, JSON, recipientJson(id, "\"   \"", "\"2027-01-01T00:00:00Z\""));
        refusedRecipient(Reason.UNPROCESSABLE, JSON, recipientJson(id, "\"fin\\u0007alité\"", "\"2027-01-01T00:00:00Z\""));
        refusedRecipient(Reason.UNPROCESSABLE, JSON, recipientJson(id, "\"x\"", "\"2026-12-02T10:00:00Z\"")); // pas futur
        refusedRecipient(Reason.UNPROCESSABLE, JSON, recipientJson(id, "\"x\"", "\"2036-12-31T00:00:00Z\"")); // > 10 ans
    }

    @Test
    void theBodyIsBoundedJsonOnly() {
        String json = recipientJson("\"" + user + "\"", "\"x\"", "\"2027-01-01T00:00:00Z\"");
        for (var type : new String[] {null, "text/plain", "application/x-www-form-urlencoded", "application/jsonx"}) {
            refusedRecipient(Reason.NOT_JSON, type, json);
        }
        refusedRecipient(Reason.TOO_LARGE, JSON, json + " ".repeat(DistributionRequests.MAX_RECIPIENT_BODY));
        var broken = new InputStream() {
            @Override
            public int read() throws IOException {
                throw new IOException("client parti");
            }
        };
        assertEquals(Reason.UNREADABLE_BODY, assertThrows(DistributionException.class,
                () -> RecipientRequest.read(JSON, broken, NOW)).reason());
    }

    private static PreparationRequest preparation(String json) {
        return PreparationRequest.read(JSON, body(json));
    }

    private static String plan(UUID recipient, String quota) {
        return "{\"recipientId\": \"" + recipient + "\", \"quota\": " + quota + "}";
    }

    @Test
    void readsAPreparationWithItsRecipientsAndQuotas() {
        UUID dataset = UUID.randomUUID();
        UUID first = UUID.randomUUID();
        UUID second = UUID.randomUUID();
        var request = preparation("{\"datasetId\": \"" + dataset + "\", \"recipients\": [" + plan(first, "3") + ", "
                + plan(second, "10") + "]}");
        assertEquals(dataset, request.datasetId());
        assertEquals(2, request.recipients().size());
        assertEquals(first, request.recipients().get(0).recipientId());
        assertEquals(10, request.recipients().get(1).quota());
    }

    @Test
    void refusesInvalidPreparations() {
        UUID dataset = UUID.randomUUID();
        UUID one = UUID.randomUUID();
        String head = "{\"datasetId\": \"" + dataset + "\", \"recipients\": ";
        var thirtyOne = new StringBuilder("[");
        for (int i = 0; i < 31; i++) {
            thirtyOne.append(i == 0 ? "" : ", ").append(plan(UUID.randomUUID(), "1"));
        }
        thirtyOne.append("]");
        for (var json : new String[] {
                head + "[]}", head + thirtyOne + "}",                                    // de 1 à 30
                head + "[" + plan(one, "1") + ", " + plan(one, "2") + "]}",              // doublon
                head + "[" + plan(one, "\"3\"") + "]}", head + "[" + plan(one, "2.0") + "]}",
                head + "[{\"recipientId\": \"" + one + "\"}]}",                           // quota manquant
                head + "[" + plan(one, "1").replace("}", ", \"versionId\": 1}") + "]}",   // champ inconnu
                head + "{}}", "{\"recipients\": [" + plan(one, "1") + "]}",
                head + "[" + plan(one, "1") + "], \"versionId\": \"" + one + "\"}"}) {    // la version n'est jamais choisie
            var refusal = assertThrows(DistributionException.class, () -> preparation(json), json);
            assertEquals(Reason.INVALID_REQUEST, refusal.reason(), json);
        }
        for (var quota : new String[] {"0", "11", "-1"}) {
            var refusal = assertThrows(DistributionException.class, () -> preparation(head + "[" + plan(one, quota) + "]}"));
            assertEquals(Reason.UNPROCESSABLE, refusal.reason(), quota);
        }
        assertEquals(Reason.TOO_LARGE, assertThrows(DistributionException.class, () -> PreparationRequest.read(JSON,
                body(head + "[" + plan(one, "1") + "]}" + " ".repeat(DistributionRequests.MAX_DISTRIBUTION_BODY)))).reason());
    }
}
