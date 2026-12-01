package tn.supcom.tupletrace.api.dataset;

import tn.supcom.tupletrace.qim.engine.MarkingKey;

import javax.crypto.KDF;
import javax.crypto.SecretKey;
import javax.crypto.spec.HKDFParameterSpec;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.Objects;
import java.util.UUID;
import java.util.function.Supplier;

/**
 * Clés de marquage (filigrane QIM), dans le magasin PKCS#12 {@code TT_KEY_DIR/marking.p12}, séparé
 * de {@code datasets.p12} : les deux clés tournent indépendamment.
 *
 * <ul>
 *   <li>Secret d'exploitation : clé AES-256 d'alias {@code tt-marking-v<n>}, créée par
 *       {@code keytool -genseckey} ; mot de passe {@code TT_MARKING_KEYSTORE_PASSWORD}, relu à chaque
 *       usage et effacé ensuite. Le magasin n'est ouvert qu'à la première protection : son absence
 *       donne 503 sur cette route seulement, jamais un échec de déploiement.</li>
 *   <li>Version courante : le plus grand {@code n} présent dans le magasin. Il est enregistré dans
 *       {@code tt.dataset_protection.marking_key_version} ; la détection relira cette version-là.</li>
 *   <li>Clé maîtresse d'une protection : {@code Km = HKDF-SHA256(secret_n, info)}, avec
 *       {@code info = "TupleTrace marking master v1" || 0x00 || organisation || jeu || version source},
 *       chaque UUID sur 16 octets (taille fixe : aucune ambiguïté de concaténation). Tous ces éléments
 *       sont dans la ligne tt.dataset_protection : la même clé peut être redérivée pour la détection.
 *       Le moteur qim en tire ensuite ses propres sous-clés (usage, jeu, version de schéma).</li>
 * </ul>
 *
 * <p>Ni le secret ni Km ne sont gardés dans un champ, journalisés, renvoyés ou écrits en base.
 */
public final class MarkingKeys {
    public static final String FILE_NAME = "marking.p12";
    static final String ALIAS_PREFIX = "tt-marking-v";
    static final byte[] LABEL = "TupleTrace marking master v1".getBytes(StandardCharsets.US_ASCII);
    static final int INFO_BYTES = LABEL.length + 1 + 3 * 16;

    /** Clé maîtresse d'une protection et le numéro du secret dont elle dérive. À fermer après usage. */
    public record Derived(int version, MarkingKey key) implements AutoCloseable {
        public Derived {
            Objects.requireNonNull(key, "clé");
        }

        @Override
        public void close() {
            key.close();
        }

        @Override
        public String toString() {
            return "MarkingKeys.Derived[version=" + version + ", key=redacted]";
        }
    }

    private final DatasetKeys store;

    public MarkingKeys(Path directory, Supplier<char[]> password) {
        this.store = new DatasetKeys(directory, password, FILE_NAME, ALIAS_PREFIX);
    }

    /** Clé de la protection, dérivée du secret courant (plus grande version présente). */
    public Derived current(UUID organization, UUID dataset, UUID sourceVersion)
            throws IOException, GeneralSecurityException {
        var secret = store.current();
        return new Derived(secret.version(), derive(secret.key(), organization, dataset, sourceVersion));
    }

    /** La même clé, redérivée à partir du numéro enregistré (détection future). */
    public Derived version(int version, UUID organization, UUID dataset, UUID sourceVersion)
            throws IOException, GeneralSecurityException {
        return new Derived(version, derive(store.version(version), organization, dataset, sourceVersion));
    }

    static MarkingKey derive(SecretKey secret, UUID organization, UUID dataset, UUID sourceVersion)
            throws GeneralSecurityException {
        byte[] master = deriveBytes(secret, info(organization, dataset, sourceVersion));
        try {
            return MarkingKey.of(master);
        } finally {
            Arrays.fill(master, (byte) 0);
        }
    }

    static byte[] deriveBytes(SecretKey secret, byte[] info) throws GeneralSecurityException {
        var hkdf = KDF.getInstance("HKDF-SHA256");
        return hkdf.deriveData(HKDFParameterSpec.ofExtract().addIKM(secret).thenExpand(info, MarkingKey.LENGTH));
    }

    /** Libellé, séparateur nul, puis trois UUID de 16 octets : longueur fixe {@link #INFO_BYTES}. */
    static byte[] info(UUID organization, UUID dataset, UUID sourceVersion) {
        var info = ByteBuffer.allocate(INFO_BYTES).put(LABEL).put((byte) 0);
        for (var id : new UUID[] {organization, dataset, sourceVersion}) {
            Objects.requireNonNull(id, "identifiant");
            info.putLong(id.getMostSignificantBits()).putLong(id.getLeastSignificantBits());
        }
        return info.array();
    }

    @Override
    public String toString() {
        return "MarkingKeys[" + FILE_NAME + "]";
    }
}
