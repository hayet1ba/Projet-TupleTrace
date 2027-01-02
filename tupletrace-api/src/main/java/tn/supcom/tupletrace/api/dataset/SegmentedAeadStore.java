package tn.supcom.tupletrace.api.dataset;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.KDF;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.HKDFParameterSpec;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.PushbackInputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.LinkOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Objects;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * Stockage chiffré des contenus de jeux (format {@code .ttseg}, version 1), dans {@code TT_DATASET_DIR}.
 *
 * <h2>Format du fichier</h2>
 * <pre>
 * en-tête (46 octets) : "TTSEG" | format (1 octet) = 1 | taille de segment (4) = 65536
 *                       | version de la clé maîtresse (4) | sel aléatoire (32)
 * puis des segments   : nonce (12) | chiffré AES-256-GCM (≤ 65536) | tag (16)
 * </pre>
 *
 * <h2>Les choix, en bref</h2>
 * <ul>
 *   <li><b>Segments de 64 Kio</b> : on chiffre et on vérifie morceau par morceau, donc un fichier de
 *       50 Mio ne passe jamais en entier en mémoire, et rien n'est rendu au lecteur avant d'avoir été
 *       authentifié.</li>
 *   <li><b>Clé propre à chaque fichier (HKDF-SHA256)</b> : à partir de la clé maîtresse, du sel du
 *       fichier et de l'identité de l'objet (organisation, jeu, version). Un fichier déplacé vers
 *       un autre jeu ou une autre organisation ne se déchiffre donc pas.</li>
 *   <li><b>Nonce de 96 bits tiré par SecureRandom</b> pour chaque segment : jamais deux fois le même
 *       couple (clé, nonce), la condition de sécurité de GCM. La clé change à chaque fichier, et un
 *       fichier compte au plus ~800 segments : le risque de collision est négligeable.</li>
 *   <li><b>AAD</b> (données authentifiées mais non chiffrées) : l'en-tête complet, le numéro du
 *       segment et un drapeau « dernier segment ». Modifier l'en-tête, inverser deux segments,
 *       en supprimer ou tronquer le fichier fait échouer la vérification.</li>
 * </ul>
 */
public final class SegmentedAeadStore {
    static final byte[] MAGIC = "TTSEG".getBytes(StandardCharsets.US_ASCII);
    public static final int FORMAT_VERSION = 1;
    static final int SEGMENT_BYTES = 64 * 1024;
    static final int NONCE_BYTES = 12;
    static final int TAG_BYTES = 16;
    static final int SALT_BYTES = 32;
    static final int HEADER_BYTES = MAGIC.length + 1 + 4 + 4 + SALT_BYTES;
    private static final byte[] KDF_LABEL = "TupleTrace dataset content v1".getBytes(StandardCharsets.US_ASCII);
    private static final String UUID_NAME = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}";
    private static final Pattern STORAGE_REF = Pattern.compile(UUID_NAME + "\\.ttseg");
    private static final Pattern TEMPORARY = Pattern.compile("\\.import-" + UUID_NAME + "\\.tmp");
    private static final SecureRandom RANDOM = new SecureRandom();

    /** L'objet auquel un fichier est lié : il entre dans la dérivation de sa clé. */
    public record ObjectId(UUID organizationId, UUID datasetId, UUID versionId) {
        public ObjectId {
            Objects.requireNonNull(organizationId, "organisation");
            Objects.requireNonNull(datasetId, "jeu");
            Objects.requireNonNull(versionId, "version");
        }
    }

    /** Contenu altéré, tronqué, déplacé ou chiffré avec une autre clé. */
    public static final class CorruptedContentException extends IOException {
        CorruptedContentException(String message) {
            super(message);
        }

        CorruptedContentException(String message, Throwable cause) {
            super(message, cause);
        }
    }

    private final Path directory;
    private final DatasetKeys keys;

    public SegmentedAeadStore(Path directory, DatasetKeys keys) {
        if (!Objects.requireNonNull(directory).isAbsolute()) {
            throw new IllegalArgumentException("TT_DATASET_DIR doit être un chemin absolu");
        }
        this.directory = directory;
        this.keys = Objects.requireNonNull(keys);
    }

    // ---------------------------------------------------------------- fichiers

    /**
     * Crée un fichier temporaire vide <em>dans le même répertoire</em> que les fichiers définitifs :
     * la publication par lien physique exige le même système de fichiers.
     */
    public Path newTemporaryFile() throws IOException {
        Path file = directory.resolve(".import-" + UUID.randomUUID() + ".tmp");
        if (FileSystems.getDefault().supportedFileAttributeViews().contains("posix")) {
            return Files.createFile(file, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
        }
        return Files.createFile(file);
    }

    public static boolean isTemporaryName(Path path) {
        return TEMPORARY.matcher(path.getFileName().toString()).matches();
    }

    /** Publish a complete file without replacing an existing directory entry, even in a race. */
    public Path publish(Path temporary, String storageRef) throws IOException {
        Path target = resolve(storageRef);
        if (!directory.equals(temporary.getParent()) || !isTemporaryName(temporary)
                || !Files.isRegularFile(temporary, LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException("Invalid storage temporary");
        }
        if (Thread.currentThread().isInterrupted()) {
            throw new java.io.InterruptedIOException("Publication interrupted");
        }
        try {
            // ATOMIC_MOVE may replace a target created after an existence check.
            Files.createLink(target, temporary);
        } catch (UnsupportedOperationException unsupported) {
            throw new IOException("Storage requires hard links", unsupported);
        }
        // A crash here leaves two names for the same ciphertext. Never undo publication.
        try {
            Files.delete(temporary);
        } catch (IOException | SecurityException cleanup) {
            System.getLogger(SegmentedAeadStore.class.getName()).log(System.Logger.Level.WARNING,
                    "Temporary storage entry retained after publication");
        }
        return target;
    }

    /** Ouvre un contenu stocké et le déchiffre en flux, segment par segment. */
    public InputStream open(String storageRef, ObjectId object, int keyVersion)
            throws IOException, GeneralSecurityException {
        Path path = resolve(storageRef);
        if (!Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException("Expected regular storage file");
        }
        var file = Files.newInputStream(path, LinkOption.NOFOLLOW_LINKS);
        try {
            return decrypt(file, object, keyVersion);
        } catch (IOException | GeneralSecurityException | RuntimeException failure) {
            try { file.close(); } catch (IOException close) { failure.addSuppressed(close); }
            throw failure;
        }
    }

    Path resolve(String storageRef) {
        // Un nom, jamais un chemin : « ../ » ou un sous-répertoire sont impossibles.
        if (storageRef == null || !STORAGE_REF.matcher(storageRef).matches()) {
            throw new IllegalArgumentException("Nom de fichier de stockage invalide");
        }
        return directory.resolve(storageRef);
    }

    static void deleteQuietly(Path file) {
        if (file == null) {
            return;
        }
        try {
            Files.deleteIfExists(file);
        } catch (IOException ignored) {
            // Fichier orphelin non référencé en base : voir la procédure de nettoyage (ops/datasets).
        }
    }

    // ---------------------------------------------------------------- chiffrement

    /** Écrit l'en-tête puis renvoie un flux qui chiffre tout ce qu'on y écrit. */
    public EncryptingStream encrypt(OutputStream sink, ObjectId object) throws IOException, GeneralSecurityException {
        var master = keys.current();
        byte[] salt = new byte[SALT_BYTES];
        RANDOM.nextBytes(salt);
        byte[] header = ByteBuffer.allocate(HEADER_BYTES).put(MAGIC).put((byte) FORMAT_VERSION)
                .putInt(SEGMENT_BYTES).putInt(master.version()).put(salt).array();
        var fileKey = deriveFileKey(master.key(), salt, object);
        sink.write(header);
        return new EncryptingStream(sink, header, fileKey, master.version());
    }

    /** Lit et vérifie l'en-tête, puis renvoie un flux qui ne rend que des octets authentifiés. */
    public InputStream decrypt(InputStream source, ObjectId object, int expectedKeyVersion)
            throws IOException, GeneralSecurityException {
        byte[] header = source.readNBytes(HEADER_BYTES);
        if (header.length != HEADER_BYTES) {
            throw new CorruptedContentException("En-tête tronqué");
        }
        var fields = ByteBuffer.wrap(header);
        byte[] magic = new byte[MAGIC.length];
        fields.get(magic);
        int format = fields.get();
        int segmentBytes = fields.getInt();
        int keyVersion = fields.getInt();
        byte[] salt = new byte[SALT_BYTES];
        fields.get(salt);
        if (!Arrays.equals(magic, MAGIC) || format != FORMAT_VERSION || segmentBytes != SEGMENT_BYTES) {
            throw new CorruptedContentException("En-tête inconnu");
        }
        if (keyVersion != expectedKeyVersion) {
            throw new CorruptedContentException("Version de clé inattendue");
        }
        var fileKey = deriveFileKey(keys.version(keyVersion), salt, object);
        return new DecryptingStream(source, header, fileKey);
    }

    /** HKDF-SHA256 : extraction avec le sel du fichier, puis expansion liée à l'objet. */
    static SecretKey deriveFileKey(SecretKey master, byte[] salt, ObjectId object) throws GeneralSecurityException {
        byte[] info = ByteBuffer.allocate(KDF_LABEL.length + 48).put(KDF_LABEL)
                .put(uuid(object.organizationId())).put(uuid(object.datasetId())).put(uuid(object.versionId()))
                .array();
        var hkdf = KDF.getInstance("HKDF-SHA256");
        return hkdf.deriveKey("AES", HKDFParameterSpec.ofExtract().addIKM(master).addSalt(salt).thenExpand(info, 32));
    }

    private static byte[] uuid(UUID id) {
        return ByteBuffer.allocate(16).putLong(id.getMostSignificantBits()).putLong(id.getLeastSignificantBits()).array();
    }

    /** AAD d'un segment : en-tête | numéro (8 octets) | dernier (1 octet). */
    static byte[] aad(byte[] header, long index, boolean last) {
        return ByteBuffer.allocate(header.length + 9).put(header).putLong(index).put((byte) (last ? 1 : 0)).array();
    }

    /**
     * Flux de chiffrement. Un segment plein n'est scellé que lorsqu'un octet de plus arrive : on sait
     * alors qu'il n'est pas le dernier. {@link #finish()} scelle le dernier segment (éventuellement vide).
     */
    public static final class EncryptingStream extends OutputStream {
        private final OutputStream sink;
        private final byte[] header;
        private final SecretKey key;
        private final int keyVersion;
        private final byte[] plain = new byte[SEGMENT_BYTES];
        private int filled;
        private long index;
        private boolean finished;

        private EncryptingStream(OutputStream sink, byte[] header, SecretKey key, int keyVersion) {
            this.sink = sink;
            this.header = header;
            this.key = key;
            this.keyVersion = keyVersion;
        }

        /** Version de la clé maîtresse utilisée (à enregistrer dans tt.dataset_version.key_version). */
        public int keyVersion() {
            return keyVersion;
        }

        @Override
        public void write(int b) throws IOException {
            write(new byte[] {(byte) b}, 0, 1);
        }

        @Override
        public void write(byte[] bytes, int offset, int length) throws IOException {
            Objects.checkFromIndexSize(offset, length, bytes.length);
            if (finished) {
                throw new IOException("Flux de chiffrement terminé");
            }
            while (length > 0) {
                if (filled == SEGMENT_BYTES) {
                    seal(false);
                }
                int count = Math.min(length, SEGMENT_BYTES - filled);
                System.arraycopy(bytes, offset, plain, filled, count);
                filled += count;
                offset += count;
                length -= count;
            }
        }

        /** Scelle le dernier segment. Ne ferme pas le flux sous-jacent. */
        public void finish() throws IOException {
            if (!finished) {
                seal(true);
                finished = true;
                Arrays.fill(plain, (byte) 0);
                sink.flush();
            }
        }

        @Override
        public void close() throws IOException {
            try {
                finish();
            } finally {
                sink.close();
            }
        }

        private void seal(boolean last) throws IOException {
            byte[] nonce = new byte[NONCE_BYTES];
            RANDOM.nextBytes(nonce);
            try {
                var cipher = Cipher.getInstance("AES/GCM/NoPadding");
                cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(TAG_BYTES * 8, nonce));
                cipher.updateAAD(aad(header, index, last));
                byte[] sealed = cipher.doFinal(plain, 0, filled);
                sink.write(nonce);
                sink.write(sealed);
            } catch (GeneralSecurityException failure) {
                throw new IOException("Chiffrement impossible", failure);
            }
            index++;
            filled = 0;
        }
    }

    /** Flux de déchiffrement : un segment n'est rendu qu'après vérification de son tag. */
    private static final class DecryptingStream extends InputStream {
        private final PushbackInputStream source;
        private final byte[] header;
        private final SecretKey key;
        private final byte[] record = new byte[NONCE_BYTES + SEGMENT_BYTES + TAG_BYTES];
        private byte[] plain = new byte[0];
        private int plainAt;
        private long index;
        private boolean lastSeen;

        private DecryptingStream(InputStream source, byte[] header, SecretKey key) {
            this.source = new PushbackInputStream(source, 1);
            this.header = header;
            this.key = key;
        }

        @Override
        public int read() throws IOException {
            var one = new byte[1];
            int read = read(one, 0, 1);
            return read < 0 ? -1 : one[0] & 0xff;
        }

        @Override
        public int read(byte[] target, int offset, int length) throws IOException {
            Objects.checkFromIndexSize(offset, length, target.length);
            if (length == 0) {
                return 0;
            }
            while (plainAt == plain.length) {
                if (lastSeen) {
                    return -1;
                }
                nextSegment();
            }
            int count = Math.min(length, plain.length - plainAt);
            System.arraycopy(plain, plainAt, target, offset, count);
            plainAt += count;
            return count;
        }

        private void nextSegment() throws IOException {
            int read = source.readNBytes(record, 0, record.length);
            if (read < NONCE_BYTES + TAG_BYTES) {
                // Fin du fichier avant le segment final : fichier tronqué.
                throw new CorruptedContentException("Contenu tronqué");
            }
            boolean last = true;
            if (read == record.length) {
                int next = source.read();
                if (next != -1) {
                    source.unread(next);
                    last = false;
                }
            }
            try {
                var cipher = Cipher.getInstance("AES/GCM/NoPadding");
                cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(TAG_BYTES * 8, record, 0, NONCE_BYTES));
                cipher.updateAAD(aad(header, index, last));
                plain = cipher.doFinal(record, NONCE_BYTES, read - NONCE_BYTES);
            } catch (AEADBadTagException tampered) {
                throw new CorruptedContentException("Contenu altéré, déplacé ou tronqué", tampered);
            } catch (GeneralSecurityException failure) {
                throw new IOException("Déchiffrement impossible", failure);
            }
            plainAt = 0;
            index++;
            lastSeen = last;
        }

        @Override
        public void close() throws IOException {
            Arrays.fill(plain, (byte) 0);
            source.close();
        }
    }
}
