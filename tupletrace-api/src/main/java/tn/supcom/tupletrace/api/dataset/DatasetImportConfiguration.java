package tn.supcom.tupletrace.api.dataset;

import jakarta.enterprise.context.ApplicationScoped;
import tn.supcom.tupletrace.api.dataset.DatasetImportException.Reason;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.function.Function;

/**
 * Assemble le service d'import à partir de l'environnement, au premier import (pas au démarrage :
 * une variable manquante ne bloque pas le déploiement, elle donne 503 sur cette seule route).
 *
 * <ul>
 *   <li>{@code TT_KEY_DIR} : répertoire des magasins de clés (contient {@code datasets.p12}) ;</li>
 *   <li>{@code TT_DATASET_KEYSTORE_PASSWORD} : mot de passe de {@code datasets.p12}, lu à chaque
 *       usage comme {@code TT_KEYSTORE_PASSWORD} pour {@code totp.p12} ;</li>
 *   <li>{@code TT_DATASET_DIR} : répertoire des fichiers chiffrés {@code .ttseg} ;</li>
 *   <li>{@code TT_MARKING_KEYSTORE_PASSWORD} : mot de passe de {@code marking.p12} (même
 *       répertoire), demandé seulement par la protection.</li>
 * </ul>
 *
 * <p>Le stockage de la protection est construit de la même façon, à la première protection ;
 * le magasin de marquage n'est ouvert qu'au moment de marquer.
 *
 * <p>Un seul limiteur pour toute l'application (portée application) : voir {@link ImportLimiter}.
 */
@ApplicationScoped
public class DatasetImportConfiguration {
    static final int MAX_CONCURRENT_IMPORTS = 4;

    private final ImportLimiter limiter = new ImportLimiter(MAX_CONCURRENT_IMPORTS);
    private DatasetImportService service;
    private ProtectionStorage protection;

    public synchronized DatasetImportService service() {
        if (service == null) {
            service = build(System::getenv, limiter);
        }
        return service;
    }

    static DatasetImportService build(Function<String, String> environment, ImportLimiter limiter) {
        Path keyDirectory = directory(environment, "TT_KEY_DIR");
        Path datasetDirectory = directory(environment, "TT_DATASET_DIR");
        required(environment, "TT_DATASET_KEYSTORE_PASSWORD");
        var keys = new DatasetKeys(keyDirectory,
                () -> required(environment, "TT_DATASET_KEYSTORE_PASSWORD").toCharArray());
        return new DatasetImportService(new SegmentedAeadStore(datasetDirectory, keys), limiter);
    }

    /** Limiteur partagé : import et protection comptent ensemble (1 par organisation, 4 au total). */
    ImportLimiter limiter() {
        return limiter;
    }

    /**
     * Stockage de la protection, construit au premier appel (pas au démarrage). Une variable
     * manquante lève DatasetImportException(UNAVAILABLE), soit 503 sur /protect seulement.
     */
    synchronized ProtectionStorage protectionStorage() {
        if (protection == null) {
            protection = buildProtection(System::getenv);
        }
        return protection;
    }

    static ProtectionStorage buildProtection(Function<String, String> environment) {
        Path keyDirectory = directory(environment, "TT_KEY_DIR");
        Path datasetDirectory = directory(environment, "TT_DATASET_DIR");
        required(environment, "TT_DATASET_KEYSTORE_PASSWORD");
        required(environment, "TT_MARKING_KEYSTORE_PASSWORD");
        var keys = new DatasetKeys(keyDirectory,
                () -> required(environment, "TT_DATASET_KEYSTORE_PASSWORD").toCharArray());
        var marking = new MarkingKeys(keyDirectory,
                () -> required(environment, "TT_MARKING_KEYSTORE_PASSWORD").toCharArray());
        // Lu seulement quand une organisation a une clé SEAL active : absent, cette protection donne 503.
        ProtectionStorage.SealKeys seals = alias -> Ed25519Keys.open(keyDirectory,
                () -> required(environment, "TT_SEAL_KEYSTORE_PASSWORD").toCharArray(), alias);
        return ProtectionStorage.of(new SegmentedAeadStore(datasetDirectory, keys), marking, seals);
    }

    private static Path directory(Function<String, String> environment, String name) {
        Path path = Path.of(required(environment, name));
        if (!path.isAbsolute() || !Files.isDirectory(path)) {
            throw new DatasetImportException(Reason.UNAVAILABLE, name + " doit être un répertoire absolu existant");
        }
        return path;
    }

    private static String required(Function<String, String> environment, String name) {
        String value = environment.apply(name);
        if (value == null || value.isBlank()) {
            throw new DatasetImportException(Reason.UNAVAILABLE, "variable " + name + " absente");
        }
        return value;
    }
}
