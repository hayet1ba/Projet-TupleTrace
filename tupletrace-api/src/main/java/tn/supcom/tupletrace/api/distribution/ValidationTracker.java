package tn.supcom.tupletrace.api.distribution;

import jakarta.enterprise.context.ApplicationScoped;

import java.util.HashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;

/**
 * État en mémoire des validations asynchrones, et limiteur propre à la validation (distinct de celui de
 * l'import) : une validation à la fois par distribution, une par organisation, deux au total.
 *
 * <p>L'état est perdu au redémarrage : une distribution dont la validation était en cours reste PENDING
 * et peut être revalidée. Une seule instance WildFly est supposée.
 */
@ApplicationScoped
public class ValidationTracker {
    static final int PER_ORGANIZATION = 1;
    static final int TOTAL = 2;

    /** État exposé dans le détail d'une distribution PENDING. */
    record Status(boolean running, String lastFailure) {}

    enum Start { STARTED, DISTRIBUTION_BUSY, LIMIT_REACHED }

    private final Map<UUID, UUID> running = new HashMap<>();          // distribution -> organisation
    private final Map<UUID, String> lastFailure = new HashMap<>();
    private final Map<UUID, Integer> perOrganization = new HashMap<>();

    synchronized Start tryStart(UUID organization, UUID distribution) {
        Objects.requireNonNull(organization);
        Objects.requireNonNull(distribution);
        if (running.containsKey(distribution)) {
            return Start.DISTRIBUTION_BUSY;
        }
        if (running.size() >= TOTAL || perOrganization.getOrDefault(organization, 0) >= PER_ORGANIZATION) {
            return Start.LIMIT_REACHED;
        }
        running.put(distribution, organization);
        perOrganization.merge(organization, 1, Integer::sum);
        lastFailure.remove(distribution);
        return Start.STARTED;
    }

    /** Fin d'une validation : {@code failure} vide pour un succès. Sans effet si elle ne tournait pas. */
    synchronized void finish(UUID distribution, Optional<ValidationFailure.Code> failure) {
        var organization = running.remove(distribution);
        if (organization == null) {
            return;
        }
        perOrganization.computeIfPresent(organization, (key, count) -> count <= 1 ? null : count - 1);
        failure.ifPresentOrElse(code -> lastFailure.put(distribution, code.name()), () -> lastFailure.remove(distribution));
    }

    synchronized boolean isRunning(UUID distribution) {
        return running.containsKey(distribution);
    }

    synchronized Status status(UUID distribution) {
        return new Status(running.containsKey(distribution), lastFailure.get(distribution));
    }
}
