package tn.supcom.tupletrace.api.dataset;

import tn.supcom.tupletrace.api.dataset.DatasetImportException.Reason;

import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Semaphore;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Limite les imports simultanés (SR-DIS : un import lit jusqu'à 50 Mio et occupe un fil d'exécution).
 * <ul>
 *   <li>un seul import à la fois par organisation : sinon 429 ;</li>
 *   <li>au plus {@code maxConcurrent} imports sur le serveur : sinon 503.</li>
 * </ul>
 * On ne fait jamais attendre : la réponse est immédiate et le client réessaie plus tard.
 *
 * <p>Limite connue : l'état est en mémoire, donc valable pour <b>une seule instance WildFly</b>.
 * Avec plusieurs instances, chacune appliquerait ses propres compteurs (voir ops/datasets/README.md).
 */
final class ImportLimiter {
    /** Autorisation d'import, à fermer dans un {@code finally} (try-with-resources). */
    interface Permit extends AutoCloseable {
        @Override
        void close();
    }

    private final Set<UUID> running = ConcurrentHashMap.newKeySet();
    private final Semaphore slots;

    ImportLimiter(int maxConcurrent) {
        if (maxConcurrent < 1) {
            throw new IllegalArgumentException("au moins un import simultané");
        }
        this.slots = new Semaphore(maxConcurrent);
    }

    Permit acquire(UUID organization) {
        Objects.requireNonNull(organization, "organisation");
        if (!running.add(organization)) {
            throw new DatasetImportException(Reason.BUSY, "import déjà en cours pour l'organisation");
        }
        if (!slots.tryAcquire()) {
            running.remove(organization);
            throw new DatasetImportException(Reason.CAPACITY, "tous les créneaux d'import sont occupés");
        }
        var released = new AtomicBoolean();
        return () -> {
            if (released.compareAndSet(false, true)) {
                slots.release();
                running.remove(organization);
            }
        };
    }
}
