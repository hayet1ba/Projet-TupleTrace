package tn.supcom.tupletrace.api.distribution;

import jakarta.annotation.PostConstruct;
import jakarta.ejb.Singleton;
import jakarta.ejb.Startup;
import jakarta.ejb.TransactionManagement;
import jakarta.ejb.TransactionManagementType;

import tn.supcom.tupletrace.api.dataset.SegmentedAeadStore;

import java.io.IOException;
import java.nio.file.LinkOption;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;

/**
 * Au démarrage, supprime les fichiers temporaires orphelins {@code .import-<uuid>.tmp} de {@code TT_DATASET_DIR}
 * (laissés par un import, une protection ou une validation interrompus par un arrêt brutal), s'ils n'ont
 * pas été modifiés depuis plus de 15 minutes.
 *
 * <p><b>Hypothèse : une seule instance WildFly</b> partage {@code TT_DATASET_DIR}. Avec plusieurs
 * instances, le délai de 15 minutes protège la plupart des fichiers en cours d'écriture, mais pas une
 * écriture plus longue : ce nettoyage devrait alors être fait hors ligne. Les fichiers définitifs
 * {@code .ttseg} ne sont jamais touchés.
 */
@Singleton
@Startup
@TransactionManagement(TransactionManagementType.BEAN)
public class OrphanCleanup {
    static final Duration MINIMUM_AGE = Duration.ofMinutes(15);
    private static final System.Logger LOG = System.getLogger(OrphanCleanup.class.getName());

    @PostConstruct
    void cleanAtStartup() {
        Path directory = ValidationEnvironment.datasetDirectoryOrNull(System::getenv);
        if (directory != null) {
            int removed = clean(directory, Instant.now());
            if (removed > 0) {
                LOG.log(System.Logger.Level.INFO, "{0} fichier(s) temporaire(s) orphelin(s) supprimé(s)", removed);
            }
        }
    }

    /** Supprime les {@code .import-<uuid>.tmp} plus vieux que 15 minutes ; rend leur nombre. Ne lève jamais. */
    static int clean(Path directory, Instant now) {
        if (!Files.isDirectory(directory, LinkOption.NOFOLLOW_LINKS)) return 0;
        int removed = 0;
        try (var files = Files.newDirectoryStream(directory, ".import-*.tmp")) {
            for (Path file : files) {
                try {
                    if (SegmentedAeadStore.isTemporaryName(file) && Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)
                            && Files.getLastModifiedTime(file, LinkOption.NOFOLLOW_LINKS).toInstant().isBefore(now.minus(MINIMUM_AGE))
                            && Files.deleteIfExists(file)) {
                        removed++;
                    }
                } catch (IOException ignored) {
                    LOG.log(System.Logger.Level.WARNING, "Fichier temporaire non supprimé : {0}", file.getFileName());
                }
            }
        } catch (IOException | RuntimeException unreadable) {
            LOG.log(System.Logger.Level.WARNING, "Nettoyage des fichiers temporaires impossible");
        }
        return removed;
    }
}
