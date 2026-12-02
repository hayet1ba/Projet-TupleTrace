package tn.supcom.tupletrace.api.dataset;

import tn.supcom.tupletrace.api.dataset.ImportConfigParser.JsonNumber;

import java.math.BigDecimal;
import java.util.List;
import java.util.Map;

/**
 * Écriture JSON minimale et déterministe pour les réponses des routes de jeux et le rapport de
 * qualité : objets ({@link Map}, ordre conservé), listes, chaînes, booléens, null, entiers,
 * {@link BigDecimal}, {@link JsonNumber} (nombre relu tel quel) et doubles (NaN et infinis
 * deviennent null, faute d'équivalent JSON).
 */
public final class JsonText {
    private JsonText() {}

    public static String write(Object value) {
        var out = new StringBuilder();
        write(out, value);
        return out.toString();
    }

    private static void write(StringBuilder out, Object value) {
        switch (value) {
            case null -> out.append("null");
            case Map<?, ?> object -> {
                out.append('{');
                boolean first = true;
                for (var entry : object.entrySet()) {
                    if (!first) {
                        out.append(',');
                    }
                    first = false;
                    string(out, String.valueOf(entry.getKey()));
                    out.append(':');
                    write(out, entry.getValue());
                }
                out.append('}');
            }
            case List<?> list -> {
                out.append('[');
                for (int i = 0; i < list.size(); i++) {
                    if (i > 0) {
                        out.append(',');
                    }
                    write(out, list.get(i));
                }
                out.append(']');
            }
            case String text -> string(out, text);
            case Boolean bool -> out.append(bool);
            case Integer number -> out.append(number);
            case Long number -> out.append(number);
            case Short number -> out.append(number);
            case BigDecimal number -> out.append(number.toPlainString());
            case Double number -> out.append(Double.isFinite(number) ? number.toString() : "null");
            case JsonNumber number -> out.append(number.text());
            default -> throw new IllegalArgumentException("type JSON non pris en charge : " + value.getClass());
        }
    }

    private static void string(StringBuilder out, String text) {
        out.append('"');
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            switch (c) {
                case '"' -> out.append("\\\"");
                case '\\' -> out.append("\\\\");
                case '\n' -> out.append("\\n");
                case '\r' -> out.append("\\r");
                case '\t' -> out.append("\\t");
                default -> {
                    if (c < 0x20 || c == ' ' || c == ' ') {
                        out.append(String.format("\\u%04x", (int) c));
                    } else {
                        out.append(c);
                    }
                }
            }
        }
        out.append('"');
    }
}
