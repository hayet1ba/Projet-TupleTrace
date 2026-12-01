package tn.supcom.tupletrace.api.dataset;

import tn.supcom.tupletrace.api.dataset.DatasetProtectionException.Reason;
import tn.supcom.tupletrace.api.dataset.ImportConfigParser.JsonNumber;
import tn.supcom.tupletrace.qim.engine.MarkingParameters;

import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Paramètres de {@code POST /api/datasets/{id}/protect}, réglables par le client.
 *
 * <ul>
 *   <li>corps vide (ou {@code {}}) : valeurs par défaut ;</li>
 *   <li>{@code {"gamma": n}} : entier de 2 à 20 (bornes de MarkingParameters et du CHECK de V12),
 *       5 par défaut (environ 20 % des lignes portent le filigrane).</li>
 * </ul>
 * Rien d'autre n'est réglable : la version de clé (toujours la courante), l'algorithme, le format
 * et les limites sont fixés par le serveur. Tout champ inconnu est refusé.
 *
 * @param gamma une ligne est sélectionnée si HMAC(K_sel, pk) mod gamma = 0
 */
record ProtectionParameters(int gamma) {
    static final int MAX_BODY_BYTES = 1024;
    static final ProtectionParameters DEFAULT = new ProtectionParameters(MarkingParameters.DEFAULT.gamma());
    private static final Set<String> FIELDS = Set.of("gamma");
    private static final Pattern INTEGER = Pattern.compile("0|-?[1-9][0-9]{0,8}");

    ProtectionParameters {
        if (gamma < MarkingParameters.MIN_GAMMA || gamma > MarkingParameters.MAX_GAMMA) {
            throw new DatasetProtectionException(Reason.PARAMETERS_OUT_OF_RANGE, "gamma hors bornes");
        }
    }

    MarkingParameters marking() {
        return new MarkingParameters(gamma);
    }

    /**
     * Lit au plus 1 Kio. Un corps vide donne les valeurs par défaut ; un corps non vide doit être du
     * JSON ({@code application/json}, paramètres de type acceptés).
     */
    static ProtectionParameters read(String contentType, InputStream body) {
        byte[] bytes;
        try {
            bytes = body == null ? new byte[0] : body.readNBytes(MAX_BODY_BYTES + 1);
        } catch (IOException interrupted) {
            throw new DatasetProtectionException(Reason.UNREADABLE_BODY, "corps illisible", interrupted);
        }
        if (bytes.length > MAX_BODY_BYTES) {
            throw new DatasetProtectionException(Reason.TOO_LARGE, "corps de plus de 1 Kio");
        }
        if (bytes.length == 0) {
            return DEFAULT;
        }
        if (!isJson(contentType)) {
            throw new DatasetProtectionException(Reason.NOT_JSON, "corps non JSON");
        }
        return parse(bytes);
    }

    static boolean isJson(String contentType) {
        if (contentType == null) {
            return false;
        }
        String type = contentType.split(";", 2)[0].strip().toLowerCase(Locale.ROOT);
        return type.equals("application/json");
    }

    static ProtectionParameters parse(byte[] utf8) {
        String text;
        try {
            text = StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(utf8)).toString();
        } catch (CharacterCodingException invalid) {
            throw new DatasetProtectionException(Reason.INVALID_PARAMETERS, "UTF-8 invalide");
        }
        Object document;
        try {
            document = new ImportConfigParser.StrictJson(text).document();
        } catch (DatasetImportException invalid) {
            throw new DatasetProtectionException(Reason.INVALID_PARAMETERS, "JSON : " + invalid.detail());
        }
        if (!(document instanceof Map<?, ?> object)) {
            throw new DatasetProtectionException(Reason.INVALID_PARAMETERS, "objet JSON attendu");
        }
        for (var key : object.keySet()) {
            if (!FIELDS.contains(key)) {
                throw new DatasetProtectionException(Reason.INVALID_PARAMETERS, "champ inconnu");
            }
        }
        if (!object.containsKey("gamma")) {
            return DEFAULT;
        }
        if (!(object.get("gamma") instanceof JsonNumber number) || !INTEGER.matcher(number.text()).matches()) {
            throw new DatasetProtectionException(Reason.INVALID_PARAMETERS, "gamma doit être un entier");
        }
        return new ProtectionParameters(Integer.parseInt(number.text()));
    }
}
