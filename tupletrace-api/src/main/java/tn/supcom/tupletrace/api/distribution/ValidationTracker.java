package tn.supcom.tupletrace.api.distribution;

import jakarta.enterprise.context.ApplicationScoped;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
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
 *
 * <p><b>Validation acceptée mais jamais démarrée.</b> La ressource répond 202 puis confie le travail à un
 * appel EJB asynchrone. Si cet appel est refusé ou perdu (sécurité EJB, file asynchrone), le travail ne
 * commence jamais et {@link #finish} n'est jamais appelé : sans garde-fou, la distribution resterait « en
 * cours » pour toujours et garderait son créneau du limiteur (après deux échecs, plus aucune validation sur le
 * serveur). Le travail signale donc son départ ({@link #started}) ; une validation acceptée qui n'a pas
 * démarré après {@link #START_GRACE} est abandonnée : son créneau est libéré, la distribution reste PENDING
 * avec {@code lastFailure UNAVAILABLE}, et peut être revalidée. Une validation démarrée n'est jamais
 * abandonnée ainsi : son {@code finish} est toujours appelé (bloc {@code finally}).
 */
@ApplicationScoped
public class ValidationTracker {
    static final int PER_ORGANIZATION = 1;
    static final int TOTAL = 2;

    /** État exposé dans le détail d'une distribution PENDING. */
    record Status(boolean running, String lastFailure) {}

    enum Start { STARTED, DISTRIBUTION_BUSY, LIMIT_REACHED }

    /** Délai maximal entre l'acceptation (202) et le départ réel du travail asynchrone. */
    static final Duration START_GRACE = Duration.ofMinutes(5);
    private static final System.Logger LOG = System.getLogger(ValidationTracker.class.getName());

    /** Validation en cours : son organisation, l'heure d'acceptation, et si le travail a réellement démarré. */
    private record Entry(UUID organization, UUID attempt, Instant acceptedAt, boolean started) {}

    private final Map<UUID, Entry> running = new HashMap<>();
    private final Map<UUID, String> lastFailure = new HashMap<>();
    private final Map<UUID, Integer> perOrganization = new HashMap<>();
    private final Clock clock;

    public ValidationTracker() {
        this(Clock.systemUTC());
    }

    ValidationTracker(Clock clock) {
        this.clock = Objects.requireNonNull(clock);
    }

    synchronized Start tryStart(UUID organization, UUID distribution, UUID attempt) {
        Objects.requireNonNull(organization);
        Objects.requireNonNull(distribution);
        Objects.requireNonNull(attempt);
        abandonNeverStarted();
        if (running.containsKey(distribution)) {
            return Start.DISTRIBUTION_BUSY;
        }
        if (running.size() >= TOTAL || perOrganization.getOrDefault(organization, 0) >= PER_ORGANIZATION) {
            return Start.LIMIT_REACHED;
        }
        running.put(distribution, new Entry(organization, attempt, clock.instant(), false));
        perOrganization.merge(organization, 1, Integer::sum);
        lastFailure.remove(distribution);
        return Start.STARTED;
    }

    /** Le travail asynchrone a réellement commencé : il ne sera plus abandonné par le garde-fou. */
    synchronized boolean started(UUID distribution, UUID attempt) {
        abandonNeverStarted();
        var entry = running.get(distribution);
        if (entry == null || entry.started() || !entry.attempt().equals(attempt)) return false;
        running.put(distribution, new Entry(entry.organization(), attempt, entry.acceptedAt(), true));
        return true;
    }

    // A dispatch error may arrive after the worker has already claimed the slot.
    synchronized void dispatchFailed(UUID distribution, UUID attempt) {
        var entry = running.get(distribution);
        if (entry != null && !entry.started()) {
            finish(distribution, attempt, Optional.of(ValidationFailure.Code.UNAVAILABLE));
        }
    }

    /** Fin d'une validation : {@code failure} vide pour un succès. Sans effet si elle ne tournait pas. */
    synchronized void finish(UUID distribution, UUID attempt, Optional<ValidationFailure.Code> failure) {
        var entry = running.get(distribution);
        if (entry == null || !entry.attempt().equals(attempt)) return;
        running.remove(distribution);
        perOrganization.computeIfPresent(entry.organization(), (key, count) -> count <= 1 ? null : count - 1);
        failure.ifPresentOrElse(code -> lastFailure.put(distribution, code.name()), () -> lastFailure.remove(distribution));
    }

    synchronized boolean isRunning(UUID distribution) {
        abandonNeverStarted();
        return running.containsKey(distribution);
    }

    synchronized Status status(UUID distribution) {
        abandonNeverStarted();
        return new Status(running.containsKey(distribution), lastFailure.get(distribution));
    }

    /** Libère les validations acceptées dont le travail n'a jamais démarré dans le délai. */
    private void abandonNeverStarted() {
        Instant limit = clock.instant().minus(START_GRACE);
        var abandoned = running.entrySet().stream()
                .filter(e -> !e.getValue().started() && e.getValue().acceptedAt().isBefore(limit))
                .map(Map.Entry::getKey).toList();
        for (UUID distribution : abandoned) {
            LOG.log(System.Logger.Level.ERROR, "Validation de la distribution {0} jamais démarrée : appel asynchrone"
                    + " refusé ou perdu ; créneau libéré, distribution laissée PENDING", distribution);
            finish(distribution, running.get(distribution).attempt(), Optional.of(ValidationFailure.Code.UNAVAILABLE));
        }
    }
}
