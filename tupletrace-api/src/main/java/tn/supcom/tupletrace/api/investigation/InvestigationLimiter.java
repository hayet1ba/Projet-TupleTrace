package tn.supcom.tupletrace.api.investigation;

import jakarta.enterprise.context.ApplicationScoped;
import tn.supcom.tupletrace.api.investigation.InvestigationException.Reason;

import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Semaphore;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Quota d'enquêtes (SR-DIS-04 : « les investigations par enquêteur ; le dépassement renvoie 429 »).
 * Une enquête relit l'extrait plusieurs fois (une détection par protection, puis l'identification) :
 * <ul>
 *   <li>une seule enquête à la fois par enquêteur ;</li>
 *   <li>au plus {@link #MAX_CONCURRENT} enquêtes sur le serveur.</li>
 * </ul>
 * Séparé des limiteurs d'import et de validation. On ne fait jamais attendre : 429 immédiat.
 * Limite connue : état en mémoire, valable pour une seule instance WildFly (comme les autres limiteurs).
 */
@ApplicationScoped
public class InvestigationLimiter {
    static final int MAX_CONCURRENT = 2;

    /** Autorisation, à fermer dans un {@code finally} (try-with-resources). */
    public interface Permit extends AutoCloseable {
        @Override
        void close();
    }

    private final Set<UUID> running = ConcurrentHashMap.newKeySet();
    private final Semaphore slots;

    public InvestigationLimiter() {
        this(MAX_CONCURRENT);
    }

    InvestigationLimiter(int maxConcurrent) {
        if (maxConcurrent < 1) {
            throw new IllegalArgumentException("au moins une enquête simultanée");
        }
        this.slots = new Semaphore(maxConcurrent);
    }

    public Permit acquire(UUID investigator) {
        Objects.requireNonNull(investigator, "enquêteur");
        if (!running.add(investigator)) {
            throw new InvestigationException(Reason.TOO_MANY_REQUESTS, "enquête déjà en cours pour cet enquêteur");
        }
        if (!slots.tryAcquire()) {
            running.remove(investigator);
            throw new InvestigationException(Reason.TOO_MANY_REQUESTS, "tous les créneaux d'enquête sont occupés");
        }
        var released = new AtomicBoolean();
        return () -> {
            if (released.compareAndSet(false, true)) {
                slots.release();
                running.remove(investigator);
            }
        };
    }
}
