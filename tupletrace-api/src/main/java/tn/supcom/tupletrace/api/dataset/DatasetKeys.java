package tn.supcom.tupletrace.api.dataset;

import javax.crypto.SecretKey;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.util.Arrays;
import java.util.Collections;
import java.util.Objects;
import java.util.function.Supplier;
import java.util.regex.Pattern;

/**
 * Clés maîtresses des jeux de données, dans le magasin PKCS#12 {@code TT_KEY_DIR/datasets.p12}.
 *
 * <p>Mêmes conventions que {@code totp.p12} : clé AES-256 créée par
 * {@code keytool -genseckey}, mot de passe fourni par l'environnement (ici
 * {@code TT_DATASET_KEYSTORE_PASSWORD}) et effacé de la mémoire après usage. Le magasin est relu
 * à chaque besoin : aucune clé maîtresse n'est gardée dans un champ.
 *
 * <p>Rotation : chaque clé a l'alias {@code tt-datasets-v<n>}. On chiffre toujours avec la plus
 * grande version présente ; on déchiffre avec la version inscrite dans l'en-tête du fichier (et
 * dans {@code tt.dataset_version.key_version}). Une ancienne clé reste donc dans le magasin tant
 * qu'un fichier l'utilise.
 */
public final class DatasetKeys {
    public static final String FILE_NAME = "datasets.p12";
    static final String ALIAS_PREFIX = "tt-datasets-v";

    /** Une clé maîtresse et son numéro de version. */
    public record VersionedKey(int version, SecretKey key) {
        @Override
        public String toString() {
            return "VersionedKey[version=" + version + ", key=redacted]";
        }
    }

    private final Path directory;
    private final Supplier<char[]> password;
    private final String fileName;
    private final String aliasPrefix;
    private final Pattern alias;

    public DatasetKeys(Path directory, Supplier<char[]> password) {
        this(directory, password, FILE_NAME, ALIAS_PREFIX);
    }

    /** Même lecteur pour un autre magasin du même modèle (ex. marking.p12, alias tt-marking-v&lt;n&gt;). */
    DatasetKeys(Path directory, Supplier<char[]> password, String fileName, String aliasPrefix) {
        if (!Objects.requireNonNull(directory).isAbsolute()) {
            throw new IllegalArgumentException("TT_KEY_DIR doit être un chemin absolu");
        }
        this.directory = directory;
        this.password = Objects.requireNonNull(password);
        this.fileName = Objects.requireNonNull(fileName);
        this.aliasPrefix = Objects.requireNonNull(aliasPrefix);
        this.alias = Pattern.compile(Pattern.quote(aliasPrefix) + "([1-9][0-9]{0,8})");
    }

    /** La clé de chiffrement courante : la plus grande version présente. */
    public VersionedKey current() throws IOException, GeneralSecurityException {
        return withStore((store, secret) -> {
            int best = 0;
            for (var alias : Collections.list(store.aliases())) {
                var matcher = this.alias.matcher(alias);
                if (matcher.matches()) {
                    best = Math.max(best, Integer.parseInt(matcher.group(1)));
                }
            }
            if (best == 0) {
                throw new GeneralSecurityException("Aucune clé " + aliasPrefix + "<n> dans " + fileName);
            }
            return new VersionedKey(best, read(store, aliasPrefix, best, secret));
        });
    }

    /** La clé d'une version donnée (pour relire un fichier existant). */
    public SecretKey version(int version) throws IOException, GeneralSecurityException {
        if (version < 1) {
            throw new GeneralSecurityException("Version de clé invalide");
        }
        return withStore((store, secret) -> read(store, aliasPrefix, version, secret));
    }

    private static SecretKey read(KeyStore store, String aliasPrefix, int version, char[] secret)
            throws GeneralSecurityException {
        var key = store.getKey(aliasPrefix + version, secret);
        if (key instanceof SecretKey aes && "AES".equalsIgnoreCase(aes.getAlgorithm())) {
            byte[] encoded = aes.getEncoded();
            try {
                if (encoded != null && encoded.length == 32) {
                    return aes;
                }
            } finally {
                if (encoded != null) {
                    Arrays.fill(encoded, (byte) 0);
                }
            }
        }
        throw new GeneralSecurityException("La clé " + aliasPrefix + version + " n'est pas une clé AES-256");
    }

    @FunctionalInterface
    private interface StoreWork<T> {
        T run(KeyStore store, char[] secret) throws GeneralSecurityException;
    }

    private <T> T withStore(StoreWork<T> work) throws IOException, GeneralSecurityException {
        char[] secret = password.get();
        if (secret == null || secret.length == 0) {
            throw new GeneralSecurityException("Mot de passe du magasin de clés requis");
        }
        try {
            var store = KeyStore.getInstance("PKCS12");
            try (var stream = Files.newInputStream(directory.resolve(fileName), LinkOption.NOFOLLOW_LINKS)) {
                store.load(stream, secret);
            }
            return work.run(store, secret);
        } finally {
            Arrays.fill(secret, '\0');
        }
    }
}
