package tn.supcom.tupletrace.api.distribution;

import jakarta.enterprise.context.ApplicationScoped;
import tn.supcom.tupletrace.api.dataset.DatasetKeys;
import tn.supcom.tupletrace.api.dataset.MarkingKeys;
import tn.supcom.tupletrace.api.dataset.SegmentedAeadStore;
import tn.supcom.tupletrace.api.distribution.DistributionException.Reason;
import tn.supcom.tupletrace.domain.distribution.ValidationSource;
import tn.supcom.tupletrace.domain.distribution.jdbc.ValidationRepository.SigningKey;
import tn.supcom.tupletrace.qim.engine.MarkingKey;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.time.Duration;
import java.util.function.Function;

/**
 * Ressources de la validation, assemblées à la première validation (pas au démarrage : une variable
 * manquante donne 503 sur ces routes seulement).
 * <ul>
 *   <li>{@code TT_KEY_DIR} : {@code datasets.p12}, {@code marking.p12} et les {@code <store_alias>.p12}
 *       des clés REGISTRY ;</li>
 *   <li>{@code TT_DATASET_DIR} : fichiers chiffrés {@code .ttseg} ;</li>
 *   <li>{@code TT_DATASET_KEYSTORE_PASSWORD}, {@code TT_MARKING_KEYSTORE_PASSWORD},
 *       {@code TT_REGISTRY_KEYSTORE_PASSWORD} : lus à chaque usage, jamais gardés ;</li>
 *   <li>{@code TT_VALIDATION_TIMEOUT_MINUTES} : délai maximal, de 1 à 1 440, 30 par défaut.</li>
 * </ul>
 */
@ApplicationScoped
public class ValidationEnvironment {
    static final int DEFAULT_TIMEOUT_MINUTES = 30;
    static final int MAX_TIMEOUT_MINUTES = 24 * 60;

    private ValidationResources resources;

    synchronized ValidationResources resources() {
        if (resources == null) {
            resources = build(System::getenv);
        }
        return resources;
    }

    /** Répertoire des fichiers chiffrés, ou {@code null} s'il n'est pas configuré (nettoyage au démarrage). */
    static Path datasetDirectoryOrNull(Function<String, String> environment) {
        try {
            return directory(environment, "TT_DATASET_DIR");
        } catch (DistributionException unconfigured) {
            return null;
        }
    }

    static ValidationResources build(Function<String, String> environment) {
        Path keyDirectory = directory(environment, "TT_KEY_DIR");
        Path datasetDirectory = directory(environment, "TT_DATASET_DIR");
        required(environment, "TT_DATASET_KEYSTORE_PASSWORD");
        required(environment, "TT_MARKING_KEYSTORE_PASSWORD");
        required(environment, "TT_REGISTRY_KEYSTORE_PASSWORD");
        Duration timeout = Duration.ofMinutes(timeoutMinutes(environment.apply("TT_VALIDATION_TIMEOUT_MINUTES")));
        var store = new SegmentedAeadStore(datasetDirectory,
                new DatasetKeys(keyDirectory, () -> required(environment, "TT_DATASET_KEYSTORE_PASSWORD").toCharArray()));
        var marking = new MarkingKeys(keyDirectory,
                () -> required(environment, "TT_MARKING_KEYSTORE_PASSWORD").toCharArray());
        var generator = CopyGenerator.encrypted(store);
        return new ValidationResources() {
            @Override
            public MarkingKey markingKey(ValidationSource source) throws IOException, GeneralSecurityException {
                var derived = marking.version(source.markingKeyVersion(), source.organizationId(), source.datasetId(),
                        source.originalVersionId());
                return derived.key();
            }

            @Override
            public RegistrySigner signer(SigningKey key) throws IOException, GeneralSecurityException {
                return RegistrySigner.open(keyDirectory,
                        () -> required(environment, "TT_REGISTRY_KEYSTORE_PASSWORD").toCharArray(), key);
            }

            @Override
            public CopyGenerator generator() {
                return generator;
            }

            @Override
            public Duration timeout() {
                return timeout;
            }
        };
    }

    static int timeoutMinutes(String value) {
        if (value == null || value.isBlank()) {
            return DEFAULT_TIMEOUT_MINUTES;
        }
        try {
            int minutes = Integer.parseInt(value.strip());
            if (minutes >= 1 && minutes <= MAX_TIMEOUT_MINUTES) {
                return minutes;
            }
        } catch (NumberFormatException invalid) {
            // refusé ci-dessous
        }
        throw new DistributionException(Reason.UNAVAILABLE, "TT_VALIDATION_TIMEOUT_MINUTES hors de [1, 1440]");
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
