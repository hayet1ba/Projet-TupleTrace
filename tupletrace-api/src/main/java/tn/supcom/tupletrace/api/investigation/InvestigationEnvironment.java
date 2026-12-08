package tn.supcom.tupletrace.api.investigation;

import jakarta.enterprise.context.ApplicationScoped;
import tn.supcom.tupletrace.api.dataset.DatasetKeys;
import tn.supcom.tupletrace.api.dataset.Ed25519Keys;
import tn.supcom.tupletrace.api.dataset.MarkingKeys;
import tn.supcom.tupletrace.api.dataset.SegmentedAeadStore;
import tn.supcom.tupletrace.api.investigation.InvestigationException.Reason;
import tn.supcom.tupletrace.domain.distribution.jdbc.ValidationRepository.SigningKey;
import tn.supcom.tupletrace.domain.investigation.InvestigationTarget;
import tn.supcom.tupletrace.qim.engine.MarkingKey;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.util.function.Function;

/**
 * Ressources de l'enquête, assemblées à la première enquête (pas au démarrage : une variable manquante
 * donne 503 sur cette route seulement).
 * <ul>
 *   <li>{@code TT_KEY_DIR} : {@code datasets.p12}, {@code marking.p12}, les {@code <store_alias>.p12}
 *       des clés REGISTRY (vérification) et REPORT (signature des rapports) ;</li>
 *   <li>{@code TT_DATASET_DIR} : répertoire où l'extrait est gardé chiffré le temps de l'enquête ;</li>
 *   <li>{@code TT_DATASET_KEYSTORE_PASSWORD}, {@code TT_MARKING_KEYSTORE_PASSWORD},
 *       {@code TT_REGISTRY_KEYSTORE_PASSWORD}, {@code TT_REPORT_KEYSTORE_PASSWORD} : lus à chaque usage,
 *       jamais gardés ;</li>
 *   <li>{@code TT_SEAL_KEYSTORE_PASSWORD} : lu seulement quand un sceau est retrouvé (certificat de la clé
 *       SEAL qui l'a signé) ; absent à ce moment-là : 503.</li>
 * </ul>
 */
@ApplicationScoped
public class InvestigationEnvironment {
    private InvestigationResources resources;

    synchronized InvestigationResources resources() {
        if (resources == null) {
            resources = build(System::getenv);
        }
        return resources;
    }

    static InvestigationResources build(Function<String, String> environment) {
        Path keyDirectory = directory(environment, "TT_KEY_DIR");
        Path datasetDirectory = directory(environment, "TT_DATASET_DIR");
        for (var name : new String[] {"TT_DATASET_KEYSTORE_PASSWORD", "TT_MARKING_KEYSTORE_PASSWORD",
                "TT_REGISTRY_KEYSTORE_PASSWORD", "TT_REPORT_KEYSTORE_PASSWORD"}) {
            required(environment, name);
        }
        var store = new SegmentedAeadStore(datasetDirectory,
                new DatasetKeys(keyDirectory, () -> required(environment, "TT_DATASET_KEYSTORE_PASSWORD").toCharArray()));
        var marking = new MarkingKeys(keyDirectory,
                () -> required(environment, "TT_MARKING_KEYSTORE_PASSWORD").toCharArray());
        return new InvestigationResources() {
            @Override
            public MarkingKey markingKey(InvestigationTarget target) throws IOException, GeneralSecurityException {
                return marking.version(target.markingKeyVersion(), target.organizationId(), target.datasetId(),
                        target.sourceVersionId()).key();
            }

            @Override
            public ReportSigner reportSigner(SigningKey key) throws IOException, GeneralSecurityException {
                var pair = Ed25519Keys.open(keyDirectory,
                        () -> required(environment, "TT_REPORT_KEYSTORE_PASSWORD").toCharArray(), key.storeAlias());
                return new ReportSigner(key.keyId(), pair.privateKey(), pair.publicKey());
            }

            @Override
            public PublicKey registryPublicKey(String storeAlias) throws IOException, GeneralSecurityException {
                return Ed25519Keys.publicKey(keyDirectory,
                        () -> required(environment, "TT_REGISTRY_KEYSTORE_PASSWORD").toCharArray(), storeAlias);
            }

            @Override
            public PublicKey sealPublicKey(String storeAlias) throws IOException, GeneralSecurityException {
                return Ed25519Keys.publicKey(keyDirectory,
                        () -> required(environment, "TT_SEAL_KEYSTORE_PASSWORD").toCharArray(), storeAlias);
            }

            @Override
            public SegmentedAeadStore spoolStore() {
                return store;
            }
        };
    }

    private static Path directory(Function<String, String> environment, String name) {
        Path path = Path.of(required(environment, name));
        if (!path.isAbsolute() || !Files.isDirectory(path)) {
            throw new InvestigationException(Reason.UNAVAILABLE, name + " doit être un répertoire absolu existant");
        }
        return path;
    }

    private static String required(Function<String, String> environment, String name) {
        String value = environment.apply(name);
        if (value == null || value.isBlank()) {
            throw new InvestigationException(Reason.UNAVAILABLE, "variable " + name + " absente");
        }
        return value;
    }
}
