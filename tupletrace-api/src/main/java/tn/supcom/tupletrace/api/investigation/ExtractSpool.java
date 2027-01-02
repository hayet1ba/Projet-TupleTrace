package tn.supcom.tupletrace.api.investigation;

import tn.supcom.tupletrace.api.dataset.SegmentedAeadStore;
import tn.supcom.tupletrace.api.investigation.InvestigationException.Reason;

import java.io.IOException;
import java.io.InputStream;
import java.nio.channels.Channels;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.Objects;

/**
 * L'extrait suspect, gardé le temps de l'enquête dans un fichier temporaire <b>chiffré</b> (même format
 * que les jeux : AES-256-GCM par segments, objet {@code (organisation, jeu, id de l'enquête)}).
 *
 * <p>Pourquoi un fichier : l'enquête relit l'extrait plusieurs fois (une détection par protection, puis
 * l'identification) et ne doit jamais le charger en entier en mémoire. Pourquoi chiffré : un extrait
 * qui a fuité contient de vraies données personnelles. Le fichier porte le nom {@code .import-*.tmp} :
 * s'il restait après un arrêt brutal, OrphanCleanup le supprimerait au démarrage suivant.
 *
 * <p>Le SHA-256 et la taille sont calculés sur les octets reçus, avant chiffrement : c'est l'empreinte
 * de l'extrait citée dans le rapport (SR-NRP-03).
 */
final class ExtractSpool implements AutoCloseable {
    private static final int CHUNK = 64 * 1024;

    private final SegmentedAeadStore store;
    private final Path file;
    private final SegmentedAeadStore.ObjectId object;
    private final int keyVersion;
    private final String sha256;
    private final long bytes;

    private ExtractSpool(SegmentedAeadStore store, Path file, SegmentedAeadStore.ObjectId object, int keyVersion,
                         String sha256, long bytes) {
        this.store = store;
        this.file = file;
        this.object = object;
        this.keyVersion = keyVersion;
        this.sha256 = sha256;
        this.bytes = bytes;
    }

    /**
     * Lit tout le corps (au plus {@code maxBytes} octets, sinon 413) et l'écrit chiffré. En cas d'échec,
     * le fichier temporaire est supprimé avant de relancer.
     */
    static ExtractSpool write(SegmentedAeadStore store, SegmentedAeadStore.ObjectId object, InputStream body,
                              long maxBytes) throws IOException, GeneralSecurityException {
        Objects.requireNonNull(store, "stockage");
        Objects.requireNonNull(object, "objet");
        Objects.requireNonNull(body, "corps");
        Path file = store.newTemporaryFile();
        try {
            var digest = newDigest();
            long total = 0;
            int keyVersion;
            try (var channel = FileChannel.open(file, StandardOpenOption.WRITE, java.nio.file.LinkOption.NOFOLLOW_LINKS);
                 var encrypted = store.encrypt(Channels.newOutputStream(channel), object)) {
                byte[] chunk = new byte[CHUNK];
                while (true) {
                    int read;
                    try {
                        read = body.read(chunk);
                    } catch (IOException interrupted) {
                        throw new InvestigationException(Reason.UNREADABLE_BODY, "flux de l'extrait interrompu", interrupted);
                    }
                    if (read == -1) {
                        break;
                    }
                    total += read;
                    if (total > maxBytes) {
                        throw new InvestigationException(Reason.TOO_LARGE, "extrait au-delà de " + maxBytes + " octets");
                    }
                    digest.update(chunk, 0, read);
                    encrypted.write(chunk, 0, read);
                }
                encrypted.finish();
                channel.force(true);
                keyVersion = encrypted.keyVersion();
            }
            return new ExtractSpool(store, file, object, keyVersion, HexFormat.of().formatHex(digest.digest()), total);
        } catch (IOException | GeneralSecurityException | RuntimeException | Error failure) {
            try {
                Files.deleteIfExists(file);
            } catch (IOException | SecurityException cleanup) {
                failure.addSuppressed(cleanup);
            }
            throw failure;
        }
    }

    /** Nouvelle lecture déchiffrée et authentifiée de l'extrait, depuis le début. */
    InputStream open() throws IOException, GeneralSecurityException {
        var in = Files.newInputStream(file, java.nio.file.LinkOption.NOFOLLOW_LINKS);
        try {
            return store.decrypt(in, object, keyVersion);
        } catch (IOException | GeneralSecurityException | RuntimeException failure) {
            try { in.close(); } catch (IOException close) { failure.addSuppressed(close); }
            throw failure;
        }
    }

    String sha256() {
        return sha256;
    }

    long bytes() {
        return bytes;
    }

    Path file() {
        return file;
    }

    /** Supprime le fichier temporaire. */
    @Override
    public void close() throws IOException {
        Files.deleteIfExists(file);
    }

    private static MessageDigest newDigest() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException unavailable) {
            throw new IllegalStateException("SHA-256 indisponible", unavailable);
        }
    }
}
