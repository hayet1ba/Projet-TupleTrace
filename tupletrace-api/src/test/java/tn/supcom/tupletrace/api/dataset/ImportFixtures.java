package tn.supcom.tupletrace.api.dataset;

import javax.crypto.KeyGenerator;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.SequenceInputStream;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/** Outils communs aux tests de l'import : clés de test, corps multipart, CSV générés. */
final class ImportFixtures {
    static final String BOUNDARY = "----TupleTraceTestBoundary7MA4YWxkTrZu0gW";
    static final String CONTENT_TYPE = "multipart/form-data; boundary=" + BOUNDARY;
    static final char[] PASSWORD = "mot-de-passe-de-test-uniquement".toCharArray();

    static final String SENSOR_CONFIG = """
            {"format": "COMMA_DOT",
             "columns": [
               {"name": "record_id", "type": "INTEGER", "role": "CLE"},
               {"name": "sensor_id", "type": "CATEGORY", "role": "INTERDIT"},
               {"name": "temperature", "type": "DECIMAL", "precision": 5, "scale": 2,
                "role": "ELIGIBLE", "tolerance": 0.05, "step": 0.01}]}""";

    /** Même schéma, plus une colonne texte « note » (pour fabriquer de gros fichiers). */
    static final String SENSOR_WITH_NOTE_CONFIG = SENSOR_CONFIG.replace("}]}",
            "},\n   {\"name\": \"note\", \"type\": \"TEXT\", \"role\": \"INTERDIT\"}]}");

    static final String SENSOR_CSV = """
            record_id,sensor_id,temperature
            1,S1,21.50
            2,S1,21.75
            3,S2,19.00
            """;

    private ImportFixtures() {}

    /** Crée (ou complète) TT_KEY_DIR/datasets.p12 avec des clés AES-256 tt-datasets-v<n>. */
    static DatasetKeys keys(Path directory, int... versions) throws Exception {
        writeKeyStore(directory, DatasetKeys.FILE_NAME, DatasetKeys.ALIAS_PREFIX, versions);
        return new DatasetKeys(directory, PASSWORD::clone);
    }

    /** Crée (ou complète) TT_KEY_DIR/marking.p12 avec des secrets AES-256 tt-marking-v<n>. */
    static MarkingKeys markingKeys(Path directory, int... versions) throws Exception {
        writeKeyStore(directory, MarkingKeys.FILE_NAME, MarkingKeys.ALIAS_PREFIX, versions);
        return new MarkingKeys(directory, PASSWORD::clone);
    }

    /** Secret de marquage tel qu'il est dans le magasin de test (pour vérifier qu'il ne fuit nulle part). */
    static javax.crypto.SecretKey markingSecret(Path directory, int version) throws Exception {
        var store = KeyStore.getInstance("PKCS12");
        try (var in = Files.newInputStream(directory.resolve(MarkingKeys.FILE_NAME))) {
            store.load(in, PASSWORD);
        }
        return (javax.crypto.SecretKey) store.getKey(MarkingKeys.ALIAS_PREFIX + version, PASSWORD);
    }

    private static void writeKeyStore(Path directory, String fileName, String aliasPrefix, int... versions)
            throws Exception {
        java.util.Objects.requireNonNull(directory,
                "répertoire des clés null : un champ @TempDir lu dans @BeforeAll doit être static");
        var store = KeyStore.getInstance("PKCS12");
        Path file = directory.resolve(fileName);
        if (Files.exists(file)) {
            try (var in = Files.newInputStream(file)) {
                store.load(in, PASSWORD);
            }
        } else {
            store.load(null, PASSWORD);
        }
        var generator = KeyGenerator.getInstance("AES");
        generator.init(256);
        for (int version : versions) {
            store.setEntry(aliasPrefix + version, new KeyStore.SecretKeyEntry(generator.generateKey()),
                    new KeyStore.PasswordProtection(PASSWORD));
        }
        try (var out = Files.newOutputStream(file)) {
            store.store(out, PASSWORD);
        }
    }

    /** Une partie de formulaire : nom, nom de fichier (ou null), type (ou null), contenu. */
    record FormPart(String name, String filename, String contentType, byte[] content) {
        static FormPart config(String json) {
            return new FormPart("config", null, null, json.getBytes(StandardCharsets.UTF_8));
        }

        static FormPart file(String filename, String csv) {
            return new FormPart("file", filename, "text/csv", csv.getBytes(StandardCharsets.UTF_8));
        }
    }

    static byte[] partHeader(FormPart part, boolean first) {
        var header = new StringBuilder(first ? "" : "\r\n").append("--").append(BOUNDARY).append("\r\n")
                .append("Content-Disposition: form-data; name=\"").append(part.name()).append('"');
        if (part.filename() != null) {
            header.append("; filename=\"").append(part.filename()).append('"');
        }
        header.append("\r\n");
        if (part.contentType() != null) {
            header.append("Content-Type: ").append(part.contentType()).append("\r\n");
        }
        return header.append("\r\n").toString().getBytes(StandardCharsets.UTF_8);
    }

    static byte[] closing() {
        return ("\r\n--" + BOUNDARY + "--\r\n").getBytes(StandardCharsets.US_ASCII);
    }

    /** Corps multipart complet, comme l'enverrait un navigateur. */
    static byte[] multipart(FormPart... parts) {
        var out = new ByteArrayOutputStream();
        for (int i = 0; i < parts.length; i++) {
            out.writeBytes(partHeader(parts[i], i == 0));
            out.writeBytes(parts[i].content());
        }
        out.writeBytes(closing());
        return out.toByteArray();
    }

    /** Corps multipart dont la partie file est un flux (pour les gros fichiers générés). */
    static InputStream multipart(String config, String filename, InputStream csv) {
        var head = new ByteArrayOutputStream();
        var configPart = FormPart.config(config);
        head.writeBytes(partHeader(configPart, true));
        head.writeBytes(configPart.content());
        head.writeBytes(partHeader(new FormPart("file", filename, "text/csv", new byte[0]), false));
        return new SequenceInputStream(new SequenceInputStream(new ByteArrayInputStream(head.toByteArray()), csv),
                new ByteArrayInputStream(closing()));
    }

    /**
     * CSV « capteurs » généré à la volée, sans jamais être en mémoire : {@code rows} lignes. Compte
     * les octets réellement demandés par le lecteur.
     */
    static final class GeneratedCsv extends InputStream {
        private final long rows;
        private final String note;
        private long row = -1;
        private byte[] line = new byte[0];
        private int at;
        long served;

        GeneratedCsv(long rows) {
            this(rows, 0);
        }

        /** Avec {@code noteLength} > 0, chaque ligne porte une colonne texte « note » de cette longueur. */
        GeneratedCsv(long rows, int noteLength) {
            this.rows = rows;
            this.note = noteLength > 0 ? "," + "n".repeat(noteLength) : "";
        }

        @Override
        public int read() {
            if (at == line.length && !nextLine()) {
                return -1;
            }
            served++;
            return line[at++] & 0xff;
        }

        @Override
        public int read(byte[] target, int offset, int length) {
            if (length == 0) {
                return 0;
            }
            if (at == line.length && !nextLine()) {
                return -1;
            }
            int count = Math.min(length, line.length - at);
            System.arraycopy(line, at, target, offset, count);
            at += count;
            served += count;
            return count;
        }

        private boolean nextLine() {
            if (row >= rows) {
                return false;
            }
            String text = row < 0 ? "record_id,sensor_id,temperature" + (note.isEmpty() ? "" : ",note") + "\n"
                    : (row + 1) + ",S" + (row % 7) + "," + (row % 50) + "." + (row % 10) + "5" + note + "\n";
            row++;
            line = text.getBytes(StandardCharsets.US_ASCII);
            at = 0;
            return true;
        }
    }

    /** Flux qui ne rend que quelques octets à chaque lecture, pour couper les délimiteurs n'importe où. */
    static InputStream trickle(byte[] bytes, int maxChunk) {
        return new InputStream() {
            private int at;
            private int turn;

            @Override
            public int read() {
                return at < bytes.length ? bytes[at++] & 0xff : -1;
            }

            @Override
            public int read(byte[] target, int offset, int length) {
                if (at >= bytes.length) {
                    return -1;
                }
                int count = Math.min(Math.min(length, 1 + (turn++ % maxChunk)), bytes.length - at);
                System.arraycopy(bytes, at, target, offset, count);
                at += count;
                return count;
            }
        };
    }

    /** Une requête SQL exécutée, avec ses paramètres (index → valeur). */
    record ExecutedSql(String sql, Map<Integer, Object> parameters) {}

    /**
     * Transactions factices : passent au travail une connexion qui enregistre les requêtes (sans
     * base). Suffisant pour vérifier l'audit des refus ; l'import complet est testé sur PostgreSQL.
     */
    static final class RecordingTransactions implements BusinessTransactions {
        final List<ExecutedSql> executed = Collections.synchronizedList(new ArrayList<>());
        int runs;
        boolean failing;

        @Override
        public <T> T run(Work<T> work) throws Exception {
            runs++;
            if (failing) {
                throw new SQLException("base indisponible (test)", "08006");
            }
            return work.run(connection());
        }

        private Connection connection() {
            return (Connection) Proxy.newProxyInstance(getClass().getClassLoader(), new Class<?>[] {Connection.class},
                    (proxy, method, args) -> switch (method.getName()) {
                        case "prepareStatement" -> statement((String) args[0]);
                        case "close" -> null;
                        default -> throw new UnsupportedOperationException(method.getName());
                    });
        }

        private PreparedStatement statement(String sql) {
            var parameters = new TreeMap<Integer, Object>();
            return (PreparedStatement) Proxy.newProxyInstance(getClass().getClassLoader(),
                    new Class<?>[] {PreparedStatement.class}, (proxy, method, args) -> switch (method.getName()) {
                        case "setObject", "setString" -> {
                            parameters.put((Integer) args[0], args[1]);
                            yield null;
                        }
                        case "execute" -> {
                            executed.add(new ExecutedSql(sql, Map.copyOf(withoutNulls(parameters))));
                            yield true;
                        }
                        case "close" -> null;
                        default -> throw new UnsupportedOperationException(method.getName());
                    });
        }

        private static Map<Integer, Object> withoutNulls(Map<Integer, Object> parameters) {
            var copy = new TreeMap<Integer, Object>();
            parameters.forEach((k, v) -> copy.put(k, v == null ? "NULL" : v));
            return copy;
        }
    }

    static List<Path> filesIn(Path directory) throws IOException {
        try (var files = Files.list(directory)) {
            return files.filter(p -> !p.getFileName().toString().equals(DatasetKeys.FILE_NAME)
                    && !p.getFileName().toString().equals(MarkingKeys.FILE_NAME)).toList();
        }
    }
}
