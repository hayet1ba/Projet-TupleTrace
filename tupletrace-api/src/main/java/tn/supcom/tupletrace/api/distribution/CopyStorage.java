package tn.supcom.tupletrace.api.distribution;

import jakarta.enterprise.context.ApplicationScoped;
import tn.supcom.tupletrace.api.dataset.DatasetKeys;
import tn.supcom.tupletrace.api.dataset.SegmentedAeadStore;
import tn.supcom.tupletrace.api.distribution.DistributionException.Reason;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.function.Function;

/**
 * Stockage chiffré des copies, assemblé au premier téléchargement (pas au démarrage : une variable
 * manquante donne 503 sur cette seule route). Mêmes variables que les jeux :
 * {@code TT_KEY_DIR} ({@code datasets.p12}), {@code TT_DATASET_KEYSTORE_PASSWORD} (lu à chaque usage)
 * et {@code TT_DATASET_DIR}.
 */
@ApplicationScoped
public class CopyStorage {
    private CopyContents contents;

    synchronized CopyContents contents() {
        if (contents == null) {
            contents = CopyContents.of(build(System::getenv));
        }
        return contents;
    }

    static SegmentedAeadStore build(Function<String, String> environment) {
        Path keyDirectory = directory(environment, "TT_KEY_DIR");
        Path copyDirectory = directory(environment, "TT_DATASET_DIR");
        required(environment, "TT_DATASET_KEYSTORE_PASSWORD");
        var keys = new DatasetKeys(keyDirectory,
                () -> required(environment, "TT_DATASET_KEYSTORE_PASSWORD").toCharArray());
        return new SegmentedAeadStore(copyDirectory, keys);
    }

    private static Path directory(Function<String, String> environment, String name) {
        Path path = Path.of(required(environment, name));
        if (!path.isAbsolute() || !Files.isDirectory(path)) {
            throw new DistributionException(Reason.UNAVAILABLE, name + " doit être un répertoire absolu existant");
        }
        return path;
    }

    private static String required(Function<String, String> environment, String name) {
        String value = environment.apply(name);
        if (value == null || value.isBlank()) {
            throw new DistributionException(Reason.UNAVAILABLE, "variable " + name + " absente");
        }
        return value;
    }
}
