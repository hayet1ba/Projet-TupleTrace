package tn.supcom.tupletrace.api.dataset;

import tn.supcom.tupletrace.api.dataset.DatasetImportException.Reason;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;
import java.util.regex.Pattern;

/**
 * Lecture en flux d'un corps multipart/form-data (RFC 7578), sans jamais le charger en entier.
 *
 * <p>Pourquoi ne pas laisser RESTEasy le faire : son analyseur multipart peut mettre les parties en
 * mémoire ou dans des fichiers temporaires en clair, selon sa configuration. Ici, la ressource reçoit
 * le flux brut et cette classe ne garde qu'un tampon fixe de 64 Kio. Chaque octet lu est compté :
 * au-delà de {@code maxBodyBytes}, la lecture s'arrête (413) sans lire la suite.
 *
 * <p>Sous-ensemble strict accepté : pas de préambule, en-têtes de partie limités à
 * Content-Disposition (form-data, name, filename) et Content-Type, 4 Kio d'en-têtes au plus.
 */
final class BoundedMultipartReader {
    static final int BUFFER_BYTES = 64 * 1024;
    static final int MAX_HEADER_BYTES = 4 * 1024;
    static final int MAX_EPILOGUE_BYTES = 1024;

    // RFC 2046 §5.1.1 : 1 à 70 caractères parmi « bchars », sans espace final.
    private static final Pattern BOUNDARY = Pattern.compile("[0-9A-Za-z'()+_,\\-./:=? ]{0,69}[0-9A-Za-z'()+_,\\-./:=?]");
    private static final Pattern MEDIA_TYPE = Pattern.compile("[A-Za-z0-9!#$&^_.+-]{1,64}/[A-Za-z0-9!#$&^_.+-]{1,64}");

    /** Une partie : son nom, son nom de fichier éventuel, son type éventuel et son contenu en flux. */
    record Part(String name, String filename, String contentType, InputStream body) {}

    private final InputStream source;
    private final long maxBodyBytes;
    private final byte[] delimiter;          // CRLF "--" boundary
    private final byte[] buffer;
    private int position;
    private int limit;
    private boolean sourceEnded;
    private long consumed;
    private PartStream current;
    private boolean finished;

    /**
     * @param contentType  en-tête Content-Type de la requête (doit être multipart/form-data; boundary=...)
     * @param maxBodyBytes nombre maximal d'octets lus dans le corps
     */
    BoundedMultipartReader(InputStream source, String contentType, long maxBodyBytes) {
        this.source = Objects.requireNonNull(source);
        this.maxBodyBytes = maxBodyBytes;
        String boundary = boundary(contentType);
        this.delimiter = ("\r\n--" + boundary).getBytes(StandardCharsets.US_ASCII);
        this.buffer = new byte[BUFFER_BYTES];
        // Le corps commence par « --boundary » sans CRLF : on place un CRLF virtuel (non compté)
        // devant, pour chercher ensuite toujours le même délimiteur.
        buffer[0] = '\r';
        buffer[1] = '\n';
        limit = 2;
    }

    /** Extrait le boundary de l'en-tête Content-Type, ou refuse (415 / 400). */
    static String boundary(String contentType) {
        if (contentType == null || contentType.length() > 256) {
            throw new DatasetImportException(Reason.NOT_MULTIPART, "Content-Type absent ou trop long");
        }
        String[] pieces = contentType.split(";", -1);
        if (!pieces[0].strip().toLowerCase(Locale.ROOT).equals("multipart/form-data")) {
            throw new DatasetImportException(Reason.NOT_MULTIPART, "type de corps");
        }
        String boundary = null;
        for (int i = 1; i < pieces.length; i++) {
            String piece = pieces[i].strip();
            int equals = piece.indexOf('=');
            if (equals < 1 || !piece.substring(0, equals).strip().equalsIgnoreCase("boundary") || boundary != null) {
                throw new DatasetImportException(Reason.MALFORMED_MULTIPART, "paramètre de Content-Type");
            }
            boundary = unquote(piece.substring(equals + 1).strip());
        }
        if (boundary == null || !BOUNDARY.matcher(boundary).matches()) {
            throw new DatasetImportException(Reason.MALFORMED_MULTIPART, "boundary");
        }
        return boundary;
    }

    private static String unquote(String value) {
        if (value.length() >= 2 && value.startsWith("\"") && value.endsWith("\"")) {
            String inner = value.substring(1, value.length() - 1);
            return inner.indexOf('"') >= 0 || inner.indexOf('\\') >= 0 ? null : inner;
        }
        return value;
    }

    /**
     * Passe à la partie suivante. La partie précédente est d'abord lue jusqu'au bout (sans rien
     * garder). Renvoie vide quand le délimiteur de fin a été atteint.
     */
    Optional<Part> next() {
        if (finished) {
            return Optional.empty();
        }
        if (current == null) {
            // Première partie : le délimiteur doit être tout au début (aucun préambule accepté).
            ensure(delimiter.length);
            if (indexOfDelimiter() != position) {
                throw new DatasetImportException(Reason.MALFORMED_MULTIPART, "préambule ou délimiteur initial");
            }
            position += delimiter.length;
        } else {
            current.drain();
        }
        ensure(2);
        if (limit - position < 2) {
            throw new DatasetImportException(Reason.MALFORMED_MULTIPART, "fin de flux après un délimiteur");
        }
        byte first = buffer[position];
        byte second = buffer[position + 1];
        position += 2;
        if (first == '-' && second == '-') {
            finished = true;
            requireShortEpilogue();
            return Optional.empty();
        }
        if (first != '\r' || second != '\n') {
            throw new DatasetImportException(Reason.MALFORMED_MULTIPART, "après un délimiteur");
        }
        current = new PartStream();
        return Optional.of(readHeaders(current));
    }

    /** Octets du corps lus jusqu'ici (en-têtes et délimiteurs compris). */
    long consumed() {
        return consumed;
    }

    /** Lit une partie entière en mémoire, au plus {@code maxBytes} octets (pour la configuration). */
    static byte[] readSmall(Part part, int maxBytes) {
        var out = new ByteArrayOutputStream();
        var chunk = new byte[1024];
        try {
            int read;
            while ((read = part.body().read(chunk)) != -1) {
                if (out.size() + read > maxBytes) {
                    throw new DatasetImportException(Reason.TOO_LARGE, "partie " + part.name());
                }
                out.write(chunk, 0, read);
            }
        } catch (IOException impossible) {
            throw new DatasetImportException(Reason.UNREADABLE_BODY, "partie " + part.name(), impossible);
        }
        return out.toByteArray();
    }

    private Part readHeaders(PartStream body) {
        String name = null;
        String filename = null;
        String contentType = null;
        boolean sawDisposition = false;
        boolean sawType = false;
        int headerBytes = 0;
        while (true) {
            String line = readHeaderLine(MAX_HEADER_BYTES - headerBytes);
            headerBytes += line.length() + 2;
            if (line.isEmpty()) {
                break;
            }
            int colon = line.indexOf(':');
            if (colon < 1) {
                throw new DatasetImportException(Reason.MALFORMED_MULTIPART, "en-tête de partie");
            }
            String header = line.substring(0, colon).strip().toLowerCase(Locale.ROOT);
            String value = line.substring(colon + 1).strip();
            switch (header) {
                case "content-disposition" -> {
                    if (sawDisposition) {
                        throw new DatasetImportException(Reason.MALFORMED_MULTIPART, "Content-Disposition en double");
                    }
                    sawDisposition = true;
                    String[] disposition = disposition(value);
                    name = disposition[0];
                    filename = disposition[1];
                }
                case "content-type" -> {
                    if (sawType) {
                        throw new DatasetImportException(Reason.MALFORMED_MULTIPART, "Content-Type en double");
                    }
                    sawType = true;
                    contentType = mediaType(value);
                }
                default -> throw new DatasetImportException(Reason.MALFORMED_MULTIPART, "en-tête de partie inattendu");
            }
        }
        if (name == null) {
            throw new DatasetImportException(Reason.MALFORMED_MULTIPART, "partie sans nom");
        }
        return new Part(name, filename, contentType, body);
    }

    /** « form-data; name="x"; filename="y" » → {name, filename}. */
    private static String[] disposition(String value) {
        var parameters = splitParameters(value);
        if (parameters.length == 0 || !parameters[0].equalsIgnoreCase("form-data")) {
            throw new DatasetImportException(Reason.MALFORMED_MULTIPART, "Content-Disposition");
        }
        String name = null;
        String filename = null;
        for (int i = 1; i < parameters.length; i++) {
            String parameter = parameters[i];
            int equals = parameter.indexOf('=');
            if (equals < 1) {
                throw new DatasetImportException(Reason.MALFORMED_MULTIPART, "paramètre de Content-Disposition");
            }
            String key = parameter.substring(0, equals).strip().toLowerCase(Locale.ROOT);
            String raw = parameter.substring(equals + 1).strip();
            if (raw.length() < 2 || !raw.startsWith("\"") || !raw.endsWith("\"")) {
                throw new DatasetImportException(Reason.MALFORMED_MULTIPART, "valeur non entre guillemets");
            }
            String text = raw.substring(1, raw.length() - 1);
            if (text.indexOf('"') >= 0 || text.indexOf('\\') >= 0) {
                throw new DatasetImportException(Reason.MALFORMED_MULTIPART, "guillemet dans une valeur");
            }
            if (key.equals("name") && name == null) {
                name = text;
            } else if (key.equals("filename") && filename == null) {
                filename = text;
            } else {
                throw new DatasetImportException(Reason.MALFORMED_MULTIPART, "paramètre inconnu ou en double");
            }
        }
        return new String[] {name, filename};
    }

    /** Découpe sur « ; » en dehors des guillemets. */
    private static String[] splitParameters(String value) {
        var parts = new java.util.ArrayList<String>();
        var currentPart = new StringBuilder();
        boolean quoted = false;
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c == '"') {
                quoted = !quoted;
            }
            if (c == ';' && !quoted) {
                parts.add(currentPart.toString().strip());
                currentPart.setLength(0);
            } else {
                currentPart.append(c);
            }
        }
        if (quoted) {
            throw new DatasetImportException(Reason.MALFORMED_MULTIPART, "guillemet non fermé");
        }
        parts.add(currentPart.toString().strip());
        return parts.toArray(String[]::new);
    }

    /** Garde le type principal en minuscules (« text/csv; charset=utf-8 » → « text/csv »). */
    private static String mediaType(String value) {
        String type = value.split(";", 2)[0].strip();
        if (!MEDIA_TYPE.matcher(type).matches()) {
            throw new DatasetImportException(Reason.MALFORMED_MULTIPART, "Content-Type de partie");
        }
        return type.toLowerCase(Locale.ROOT);
    }

    /** Une ligne d'en-tête terminée par CRLF, décodée en UTF-8 strict (noms de fichier accentués). */
    private String readHeaderLine(int budget) {
        var line = new ByteArrayOutputStream();
        while (true) {
            ensure(1);
            if (position >= limit) {
                throw new DatasetImportException(Reason.MALFORMED_MULTIPART, "en-têtes de partie interrompus");
            }
            byte b = buffer[position++];
            if (b == '\r') {
                ensure(1);
                if (position >= limit || buffer[position++] != '\n') {
                    throw new DatasetImportException(Reason.MALFORMED_MULTIPART, "fin de ligne d'en-tête");
                }
                break;
            }
            if (b == '\n' || b == 0) {
                throw new DatasetImportException(Reason.MALFORMED_MULTIPART, "caractère interdit dans un en-tête");
            }
            line.write(b);
            if (line.size() + 2 > budget) {
                throw new DatasetImportException(Reason.MALFORMED_MULTIPART, "en-têtes de partie trop longs");
            }
        }
        try {
            return StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(line.toByteArray())).toString();
        } catch (CharacterCodingException invalid) {
            throw new DatasetImportException(Reason.MALFORMED_MULTIPART, "en-tête non UTF-8");
        }
    }

    /** Après le délimiteur final, on tolère un court épilogue (souvent un simple CRLF), puis rien. */
    private void requireShortEpilogue() {
        long epilogue = limit - position;
        position = limit;
        while (!sourceEnded) {
            fill();
            epilogue += limit - position;
            position = limit;
            if (epilogue > MAX_EPILOGUE_BYTES) {
                throw new DatasetImportException(Reason.MALFORMED_MULTIPART, "données après la fin du multipart");
            }
        }
    }

    /** Remplit le tampon jusqu'à avoir au moins {@code wanted} octets non lus, sauf fin de flux. */
    private void ensure(int wanted) {
        while (limit - position < wanted && !sourceEnded) {
            fill();
        }
    }

    private void fill() {
        if (position > 0) {
            System.arraycopy(buffer, position, buffer, 0, limit - position);
            limit -= position;
            position = 0;
        }
        if (limit == buffer.length) {
            return;
        }
        int read;
        try {
            read = source.read(buffer, limit, buffer.length - limit);
        } catch (IOException interrupted) {
            throw new DatasetImportException(Reason.UNREADABLE_BODY, "lecture du corps", interrupted);
        }
        if (read < 0) {
            sourceEnded = true;
            return;
        }
        consumed += read;
        if (consumed > maxBodyBytes) {
            throw new DatasetImportException(Reason.TOO_LARGE, "corps au-delà de " + maxBodyBytes + " octets");
        }
        limit += read;
    }

    /** Position du délimiteur dans les octets non lus, ou -1. */
    private int indexOfDelimiter() {
        int last = limit - delimiter.length;
        outer:
        for (int i = position; i <= last; i++) {
            if (buffer[i] != '\r') {
                continue;
            }
            for (int j = 1; j < delimiter.length; j++) {
                if (buffer[i + j] != delimiter[j]) {
                    continue outer;
                }
            }
            return i;
        }
        return -1;
    }

    /**
     * Contenu d'une partie : renvoie les octets jusqu'au prochain délimiteur. Les derniers octets du
     * tampon sont retenus tant qu'ils pourraient être le début d'un délimiteur coupé en deux lectures.
     */
    private final class PartStream extends InputStream {
        private boolean ended;

        @Override
        public int read() {
            var one = new byte[1];
            int read = read(one, 0, 1);
            return read < 0 ? -1 : one[0] & 0xff;
        }

        @Override
        public int read(byte[] target, int offset, int length) {
            Objects.checkFromIndexSize(offset, length, target.length);
            if (ended) {
                return -1;
            }
            if (length == 0) {
                return 0;
            }
            while (true) {
                ensure(delimiter.length);
                int found = indexOfDelimiter();
                int safe;
                if (found >= 0) {
                    safe = found - position;
                } else if (sourceEnded) {
                    throw new DatasetImportException(Reason.MALFORMED_MULTIPART, "partie non terminée");
                } else {
                    safe = limit - position - (delimiter.length - 1);
                }
                if (safe > 0) {
                    int count = Math.min(safe, length);
                    System.arraycopy(buffer, position, target, offset, count);
                    position += count;
                    return count;
                }
                if (found == position) {
                    position += delimiter.length;
                    ended = true;
                    return -1;
                }
                fill(); // pas assez d'octets sûrs : on lit la suite du flux
            }
        }

        void drain() {
            var sink = new byte[4096];
            while (read(sink, 0, sink.length) != -1) {
                // on jette le reste de la partie
            }
        }
    }
}
