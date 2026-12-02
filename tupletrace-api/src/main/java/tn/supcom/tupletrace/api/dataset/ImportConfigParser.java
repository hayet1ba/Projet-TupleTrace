package tn.supcom.tupletrace.api.dataset;

import tn.supcom.tupletrace.api.dataset.DatasetImportException.Reason;
import tn.supcom.tupletrace.domain.dataset.AttributeRole;
import tn.supcom.tupletrace.domain.dataset.DataType;
import tn.supcom.tupletrace.domain.dataset.DatasetAttribute;
import tn.supcom.tupletrace.domain.dataset.DatasetSchemaDefinition;
import tn.supcom.tupletrace.qim.ingest.CsvFormat;
import tn.supcom.tupletrace.qim.schema.Attribute;
import tn.supcom.tupletrace.qim.schema.AttributeType;
import tn.supcom.tupletrace.qim.schema.DatasetSchema;
import tn.supcom.tupletrace.qim.schema.Role;
import tn.supcom.tupletrace.qim.schema.SchemaException;

import java.math.BigDecimal;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.text.Normalizer;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * Lit la partie « config » (contrat D1 : le client déclare le schéma, le serveur ne devine rien).
 *
 * <pre>{@code
 * {"format": "COMMA_DOT",
 *  "columns": [
 *    {"name": "record_id",   "type": "INTEGER", "role": "CLE"},
 *    {"name": "sensor_id",   "type": "CATEGORY", "role": "INTERDIT"},
 *    {"name": "temperature", "type": "DECIMAL", "precision": 5, "scale": 2,
 *     "role": "ELIGIBLE", "tolerance": 0.05, "step": 0.01}]}
 * }</pre>
 *
 * <p>Règles : 16 Kio au plus, UTF-8 strict, champs inconnus et clés en double refusés, nombres
 * décimaux simples (pas d'exposant, 18 chiffres au plus de chaque côté). L'identifiant d'attribut
 * est la position dans {@code columns} (1, 2, 3...). Si {@code step} est absent pour une colonne
 * ELIGIBLE, il vaut la résolution de la colonne (1 pour INTEGER, 10^-scale pour DECIMAL).
 *
 * <p>Le même schéma est construit deux fois : pour la base (modèle domain) et pour le moteur
 * (qim). Les deux appliquent leurs propres règles ; un refus de l'un ou de l'autre donne 422.
 */
public final class ImportConfigParser {
    static final int MAX_CONFIG_BYTES = 16 * 1024;
    static final int SCHEMA_VERSION = 1;

    private static final Set<String> ROOT_FIELDS = Set.of("format", "columns");
    private static final Set<String> COLUMN_FIELDS =
            Set.of("name", "type", "precision", "scale", "role", "tolerance", "step");
    private static final Pattern DECIMAL = Pattern.compile("-?(0|[1-9][0-9]{0,17})(\\.[0-9]{1,18})?");
    private static final Pattern SMALL_INTEGER = Pattern.compile("0|[1-9][0-9]?");

    /** Configuration validée : format du fichier reçu et schéma pour la base. */
    record ImportConfig(CsvFormat format, DatasetSchemaDefinition definition) {
        /** Le même schéma, pour le moteur qim, rattaché au jeu {@code datasetId}. */
        DatasetSchema qimSchema(UUID datasetId) {
            try {
                return toQimSchema(definition, datasetId);
            } catch (SchemaException refused) {
                throw new DatasetImportException(Reason.INVALID_SCHEMA, "qim : " + refused.code(), refused);
            }
        }
    }

    /** Schéma enregistré (domain) converti pour le moteur qim, rattaché au jeu {@code datasetId}. */
    public static DatasetSchema toQimSchema(DatasetSchemaDefinition definition, UUID datasetId) {
        var attributes = new ArrayList<Attribute>();
        for (var column : definition.attributes()) {
            attributes.add(new Attribute(column.attributeId(), column.name(), qimType(column),
                    Role.valueOf(column.role().name()), column.tolerance(), column.step()));
        }
        return new DatasetSchema(datasetId, definition.schemaVersion(), attributes);
    }

    private static AttributeType qimType(DatasetAttribute column) {
        return switch (column.type()) {
            case INTEGER -> new AttributeType.IntegerType();
            case DECIMAL -> new AttributeType.DecimalType(column.precision(), column.scale());
            case TEXT -> new AttributeType.TextType();
            case DATE -> new AttributeType.DateType();
            case CATEGORY -> new AttributeType.CategoryType();
        };
    }

    private ImportConfigParser() {}

    static ImportConfig parse(byte[] utf8) {
        if (utf8.length > MAX_CONFIG_BYTES) {
            throw new DatasetImportException(Reason.TOO_LARGE, "configuration");
        }
        String text;
        try {
            text = StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(utf8)).toString();
        } catch (CharacterCodingException invalid) {
            throw invalid("configuration non UTF-8");
        }
        var root = object(new StrictJson(text).document(), "racine");
        requireOnly(root, ROOT_FIELDS, "racine");

        CsvFormat format = CsvFormat.COMMA_DOT;
        if (root.containsKey("format")) {
            format = switch (string(root.get("format"), "format")) {
                case "COMMA_DOT" -> CsvFormat.COMMA_DOT;
                case "SEMICOLON_COMMA" -> CsvFormat.SEMICOLON_COMMA;
                default -> throw invalid("format inconnu");
            };
        }
        if (!(root.get("columns") instanceof List<?> columns)) {
            throw invalid("columns doit être une liste");
        }
        var attributes = new ArrayList<DatasetAttribute>();
        try {
            for (int i = 0; i < columns.size(); i++) {
                attributes.add(column(i + 1, object(columns.get(i), "colonne")));
            }
            return new ImportConfig(format, new DatasetSchemaDefinition(SCHEMA_VERSION, attributes));
        } catch (IllegalArgumentException | NullPointerException refused) {
            // Règles du modèle (mêmes que les CHECK SQL de V10) : configuration lisible mais incohérente.
            throw new DatasetImportException(Reason.INVALID_SCHEMA, "règle du schéma", refused);
        }
    }

    private static DatasetAttribute column(int attributeId, Map<String, Object> column) {
        requireOnly(column, COLUMN_FIELDS, "colonne " + attributeId);
        String name = Normalizer.normalize(string(column.get("name"), "name"), Normalizer.Form.NFC);
        DataType type = enumValue(DataType.class, column.get("type"), "type");
        AttributeRole role = enumValue(AttributeRole.class, column.get("role"), "role");
        Integer precision = smallInteger(column.get("precision"));
        Integer scale = smallInteger(column.get("scale"));
        BigDecimal tolerance = column.containsKey("tolerance") ? decimal(column.get("tolerance")) : BigDecimal.ZERO;
        BigDecimal step = column.containsKey("step") ? decimal(column.get("step")) : null;
        if (role == AttributeRole.ELIGIBLE && step == null) {
            // D1 : sans pas déclaré, on prend la résolution de la colonne.
            step = type == DataType.DECIMAL && scale != null ? BigDecimal.ONE.scaleByPowerOfTen(-scale) : BigDecimal.ONE;
        }
        return new DatasetAttribute(attributeId, name, type, precision, scale, role, tolerance, step);
    }

    private static void requireOnly(Map<String, Object> object, Set<String> allowed, String where) {
        for (var key : object.keySet()) {
            if (!allowed.contains(key)) {
                throw invalid("champ inconnu dans " + where);
            }
        }
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> object(Object value, String where) {
        if (value instanceof Map<?, ?> map) {
            return (Map<String, Object>) map;
        }
        throw invalid(where + " doit être un objet");
    }

    private static String string(Object value, String field) {
        if (value instanceof String text) {
            return text;
        }
        throw invalid(field + " doit être une chaîne");
    }

    private static <E extends Enum<E>> E enumValue(Class<E> type, Object value, String field) {
        String text = string(value, field);
        for (var constant : type.getEnumConstants()) {
            if (constant.name().equals(text)) {
                return constant;
            }
        }
        throw invalid(field + " inconnu");
    }

    private static Integer smallInteger(Object value) {
        if (value == null) {
            return null;
        }
        if (value instanceof JsonNumber(String text) && SMALL_INTEGER.matcher(text).matches()) {
            return Integer.valueOf(text);
        }
        throw invalid("precision et scale sont des entiers de 0 à 99");
    }

    private static BigDecimal decimal(Object value) {
        if (value instanceof JsonNumber(String text) && DECIMAL.matcher(text).matches()) {
            return new BigDecimal(text);
        }
        throw invalid("nombre décimal attendu, sans exposant");
    }

    private static DatasetImportException invalid(String detail) {
        return new DatasetImportException(Reason.INVALID_CONFIG, detail);
    }

    /** Nombre JSON gardé sous sa forme texte : il est validé puis converti sans arrondi. */
    public record JsonNumber(String text) {}

    /**
     * Analyseur JSON strict et borné (RFC 8259), écrit ici pour contrôler ce que les bibliothèques
     * laissent souvent passer : clés en double (refusées), profondeur (4), taille des chaînes (256 par
     * défaut), nombre d'éléments (64 par liste, 16 par objet). Partagé par les routes de distribution.
     * Une erreur lève DatasetImportException (motif INVALID_CONFIG).
     */
    public static final class StrictJson {
        private static final int MAX_DEPTH = 4;
        private static final int DEFAULT_MAX_STRING = 256;
        private static final int MAX_ITEMS = 64;
        private static final int MAX_FIELDS = 16;
        private final String text;
        private final int maxString;
        private int at;

        public StrictJson(String text) {
            this(text, DEFAULT_MAX_STRING);
        }

        /** Avec une longueur maximale de chaîne différente (ex. 500 pour une finalité de destinataire). */
        public StrictJson(String text, int maxString) {
            if (maxString < 1) {
                throw new IllegalArgumentException("longueur maximale invalide");
            }
            this.text = text;
            this.maxString = maxString;
        }

        public Object document() {
            Object value = value(0);
            skipSpace();
            if (at != text.length()) {
                throw invalid("texte après le document JSON");
            }
            return value;
        }

        private Object value(int depth) {
            skipSpace();
            if (at >= text.length()) {
                throw invalid("JSON incomplet");
            }
            char c = text.charAt(at);
            return switch (c) {
                case '{' -> object(depth + 1);
                case '[' -> array(depth + 1);
                case '"' -> string();
                case 't' -> literal("true", Boolean.TRUE);
                case 'f' -> literal("false", Boolean.FALSE);
                case 'n' -> literal("null", null);
                default -> number();
            };
        }

        private Map<String, Object> object(int depth) {
            checkDepth(depth);
            at++;
            var result = new LinkedHashMap<String, Object>();
            skipSpace();
            if (peek('}')) {
                at++;
                return result;
            }
            while (true) {
                skipSpace();
                if (!peek('"')) {
                    throw invalid("clé attendue");
                }
                String key = string();
                skipSpace();
                expect(':');
                if (result.containsKey(key)) {
                    throw invalid("clé en double");
                }
                result.put(key, value(depth));
                if (result.size() > MAX_FIELDS) {
                    throw invalid("trop de champs");
                }
                skipSpace();
                if (peek(',')) {
                    at++;
                } else {
                    expect('}');
                    return result;
                }
            }
        }

        private List<Object> array(int depth) {
            checkDepth(depth);
            at++;
            var result = new ArrayList<Object>();
            skipSpace();
            if (peek(']')) {
                at++;
                return result;
            }
            while (true) {
                result.add(value(depth));
                if (result.size() > MAX_ITEMS) {
                    throw invalid("liste trop longue");
                }
                skipSpace();
                if (peek(',')) {
                    at++;
                } else {
                    expect(']');
                    return result;
                }
            }
        }

        private String string() {
            at++; // guillemet ouvrant
            var out = new StringBuilder();
            while (true) {
                if (at >= text.length()) {
                    throw invalid("chaîne non terminée");
                }
                char c = text.charAt(at++);
                if (c == '"') {
                    break;
                }
                if (c < 0x20) {
                    throw invalid("caractère de contrôle dans une chaîne");
                }
                if (c == '\\') {
                    if (at >= text.length()) {
                        throw invalid("échappement incomplet");
                    }
                    char e = text.charAt(at++);
                    switch (e) {
                        case '"', '\\', '/' -> out.append(e);
                        case 'b' -> out.append('\b');
                        case 'f' -> out.append('\f');
                        case 'n' -> out.append('\n');
                        case 'r' -> out.append('\r');
                        case 't' -> out.append('\t');
                        case 'u' -> out.append(unicodeEscape());
                        default -> throw invalid("échappement inconnu");
                    }
                } else {
                    out.append(c);
                }
                if (out.length() > maxString) {
                    throw invalid("chaîne trop longue");
                }
            }
            String result = out.toString();
            for (int i = 0; i < result.length(); i++) {
                char c = result.charAt(i);
                // Une moitié de paire UTF-16 isolée n'est pas un texte valide.
                if (Character.isHighSurrogate(c) && (i + 1 >= result.length() || !Character.isLowSurrogate(result.charAt(++i)))
                        || Character.isLowSurrogate(c)) {
                    throw invalid("caractère Unicode incomplet");
                }
            }
            return result;
        }

        private char unicodeEscape() {
            if (at + 4 > text.length()) {
                throw invalid("échappement \\u incomplet");
            }
            int value = 0;
            for (int i = 0; i < 4; i++) {
                int digit = Character.digit(text.charAt(at++), 16);
                if (digit < 0) {
                    throw invalid("échappement \\u invalide");
                }
                value = value * 16 + digit;
            }
            return (char) value;
        }

        private JsonNumber number() {
            int start = at;
            while (at < text.length() && "+-0123456789.eE".indexOf(text.charAt(at)) >= 0) {
                at++;
                if (at - start > 40) {
                    throw invalid("nombre trop long");
                }
            }
            if (start == at) {
                throw invalid("valeur JSON inattendue");
            }
            return new JsonNumber(text.substring(start, at));
        }

        private Object literal(String word, Object value) {
            if (!text.startsWith(word, at)) {
                throw invalid("valeur JSON inattendue");
            }
            at += word.length();
            return value;
        }

        private void checkDepth(int depth) {
            if (depth > MAX_DEPTH) {
                throw invalid("JSON trop profond");
            }
        }

        private void skipSpace() {
            while (at < text.length() && " \t\r\n".indexOf(text.charAt(at)) >= 0) {
                at++;
            }
        }

        private boolean peek(char c) {
            return at < text.length() && text.charAt(at) == c;
        }

        private void expect(char c) {
            if (!peek(c)) {
                throw invalid("« " + c + " » attendu");
            }
            at++;
        }
    }
}
