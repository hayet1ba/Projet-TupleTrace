package tn.supcom.tupletrace.api.distribution;

import tn.supcom.tupletrace.api.dataset.DatasetImportException;
import tn.supcom.tupletrace.api.dataset.ImportConfigParser.JsonNumber;
import tn.supcom.tupletrace.api.dataset.ImportConfigParser.StrictJson;
import tn.supcom.tupletrace.api.distribution.DistributionException.Reason;

import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * Lecture stricte des corps JSON des routes de distribution : taille bornée, application/json,
 * UTF-8 valide, JSON strict (clés en double refusées), objet racine, aucun champ inconnu.
 */
final class JsonRequests {
    private static final Pattern CANONICAL_UUID =
            Pattern.compile("[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}");
    private static final Pattern INTEGER = Pattern.compile("0|-?[1-9][0-9]{0,8}");

    private JsonRequests() {}

    /** Lit au plus {@code maxBytes} octets ; un corps vide, trop gros ou non JSON est refusé. */
    static Map<String, Object> object(String contentType, InputStream body, int maxBytes, int maxString) {
        byte[] bytes;
        try {
            bytes = body == null ? new byte[0] : body.readNBytes(maxBytes + 1);
        } catch (IOException interrupted) {
            throw new DistributionException(Reason.UNREADABLE_BODY, "corps illisible", interrupted);
        }
        if (bytes.length > maxBytes) {
            throw new DistributionException(Reason.TOO_LARGE, "corps trop gros");
        }
        if (bytes.length == 0) {
            throw new DistributionException(Reason.INVALID_REQUEST, "corps JSON requis");
        }
        if (!isJson(contentType)) {
            throw new DistributionException(Reason.NOT_JSON, "corps non JSON");
        }
        String text;
        try {
            text = StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(bytes)).toString();
        } catch (CharacterCodingException invalid) {
            throw new DistributionException(Reason.INVALID_REQUEST, "UTF-8 invalide");
        }
        Object document;
        try {
            document = new StrictJson(text, maxString).document();
        } catch (DatasetImportException invalid) {
            throw new DistributionException(Reason.INVALID_REQUEST, "JSON : " + invalid.detail());
        }
        return asObject(document, "racine");
    }

    static boolean isJson(String contentType) {
        if (contentType == null) {
            return false;
        }
        return contentType.split(";", 2)[0].strip().toLowerCase(Locale.ROOT).equals("application/json");
    }

    @SuppressWarnings("unchecked")
    static Map<String, Object> asObject(Object value, String where) {
        if (!(value instanceof Map<?, ?> map)) {
            throw new DistributionException(Reason.INVALID_REQUEST, where + " : objet JSON attendu");
        }
        return (Map<String, Object>) map;
    }

    static List<?> asList(Object value, String where) {
        if (!(value instanceof List<?> list)) {
            throw new DistributionException(Reason.INVALID_REQUEST, where + " : liste JSON attendue");
        }
        return list;
    }

    /** Refuse tout champ hors de {@code allowed} et exige tous ceux de {@code required}. */
    static void fields(Map<String, Object> object, Set<String> allowed, Set<String> required, String where) {
        for (var key : object.keySet()) {
            if (!allowed.contains(key)) {
                throw new DistributionException(Reason.INVALID_REQUEST, where + " : champ inconnu");
            }
        }
        for (var key : required) {
            if (!object.containsKey(key)) {
                throw new DistributionException(Reason.INVALID_REQUEST, where + " : champ manquant " + key);
            }
        }
    }

    static String string(Map<String, Object> object, String key) {
        if (!(object.get(key) instanceof String value)) {
            throw new DistributionException(Reason.INVALID_REQUEST, key + " doit être une chaîne");
        }
        return value;
    }

    static UUID uuid(Map<String, Object> object, String key) {
        return uuid(object.get(key)).orElseThrow(
                () -> new DistributionException(Reason.INVALID_REQUEST, key + " doit être un UUID"));
    }

    /** UUID canonique seulement (36 caractères, tirets compris) : « 1-1-1-1-1 » est refusé. */
    static Optional<UUID> uuid(Object value) {
        if (value instanceof String text && CANONICAL_UUID.matcher(text).matches()) {
            return Optional.of(UUID.fromString(text));
        }
        return Optional.empty();
    }

    static int integer(Map<String, Object> object, String key) {
        if (!(object.get(key) instanceof JsonNumber number) || !INTEGER.matcher(number.text()).matches()) {
            throw new DistributionException(Reason.INVALID_REQUEST, key + " doit être un entier");
        }
        return Integer.parseInt(number.text());
    }

    /** Instant ISO-8601 avec fuseau explicite (« 2027-01-31T23:59:59Z »). */
    static Instant instant(Map<String, Object> object, String key) {
        try {
            return Instant.parse(string(object, key));
        } catch (DateTimeParseException invalid) {
            throw new DistributionException(Reason.INVALID_REQUEST, key + " doit être un instant ISO-8601");
        }
    }
}
