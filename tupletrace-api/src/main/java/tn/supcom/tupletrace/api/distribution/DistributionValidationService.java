package tn.supcom.tupletrace.api.distribution;

import tn.supcom.tupletrace.api.AuditTrail.Event;
import tn.supcom.tupletrace.api.dataset.BusinessTransactions;
import tn.supcom.tupletrace.api.dataset.DatasetProtectionService;
import tn.supcom.tupletrace.api.dataset.ImportConfigParser;
import tn.supcom.tupletrace.api.dataset.SegmentedAeadStore;
import tn.supcom.tupletrace.api.distribution.DistributionException.Reason;
import tn.supcom.tupletrace.api.distribution.ValidationFailure.Code;
import tn.supcom.tupletrace.domain.dataset.DatasetSchemaDefinition;
import tn.supcom.tupletrace.domain.distribution.DistributionState;
import tn.supcom.tupletrace.domain.distribution.RegistryEntry;
import tn.supcom.tupletrace.domain.distribution.ValidationSource;
import tn.supcom.tupletrace.domain.distribution.jdbc.ValidationRepository.SigningKey;
import tn.supcom.tupletrace.qim.engine.MarkingRefusedException;
import tn.supcom.tupletrace.qim.ingest.CsvRejectedException;
import tn.supcom.tupletrace.qim.schema.DatasetSchema;
import tn.supcom.tupletrace.qim.schema.SchemaException;
import tn.supcom.tupletrace.security.AccessTokens;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.sql.SQLException;
import java.time.Clock;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.function.Supplier;

/**
 * Validation (BF-FP-03, SR-AUZ-03) et révocation (BF-FP-05) d'une distribution.
 *
 * <h2>Validation</h2>
 * <ol>
 *   <li><b>{@link #start}</b>, synchrone : MFA récente ; courte lecture (absente : 404 ; pas PENDING : 409 ;
 *       validateur = préparateur : 403 audité {@code ACCESS_DENIED} dans sa propre transaction) ; source
 *       cohérente (protection trouvée, algorithme connu, schéma) sinon 503 ; une validation à la fois par
 *       distribution (409), limiteur propre (429). La ressource répond alors 202.</li>
 *   <li><b>{@link #run}</b>, asynchrone, hors transaction : clé REGISTRY active et clé de marquage de la
 *       protection, puis une copie par destinataire, en séquence (déchiffrement en flux de la PROTECTED,
 *       individualize, chiffrement, contrôle des empreintes, publication). Le délai maximal s'applique
 *       jusque-là, jamais après.</li>
 *   <li><b>Une transaction courte</b>, dans l'ordre des verrous de V16 : copies, puis pour chacune
 *       l'entrée du registre, sa signature Ed25519 et l'insertion de la signature, puis VALIDATED, puis
 *       l'audit {@code DISTRIBUTION_VALIDATED} en dernier. La base revérifie validateur et destinataires.</li>
 * </ol>
 * Échec fermé : tous les fichiers de cette validation sont supprimés, sauf si l'issue de la transaction est
 * inconnue. Seul un refus déterministe du moteur fait passer la distribution à FAILED
 * ({@code TOLERANCE_EXCEEDED}, audit {@code DISTRIBUTION_FAILED}) ; dans tous les autres cas elle reste
 * PENDING et le motif est gardé en mémoire ({@code validation.lastFailure}).
 */
final class DistributionValidationService {
    private static final Set<String> REFUSED_BY_DATABASE = Set.of("42501", "23514", "23503", "23505");
    private static final System.Logger LOG = System.getLogger(DistributionValidationService.class.getName());

    /** Validation acceptée : tout ce qu'il faut au travail asynchrone. */
    record Accepted(ValidationSource source, DatasetSchema schema, AccessTokens.Identity who, UUID correlation, UUID attempt) {}

    private record Read(ValidationSource source, DatasetSchemaDefinition schema, boolean sameActor) {}

    private final ValidationStore store;
    private final ValidationTracker tracker;
    private final Supplier<ValidationResources> resources;
    private final Clock clock;

    DistributionValidationService(ValidationStore store, ValidationTracker tracker,
                                  Supplier<ValidationResources> resources, Clock clock) {
        this.store = Objects.requireNonNull(store);
        this.tracker = Objects.requireNonNull(tracker);
        this.resources = Objects.requireNonNull(resources);
        this.clock = Objects.requireNonNull(clock);
    }

    static DistributionValidationService create(ValidationTracker tracker, Supplier<ValidationResources> resources) {
        return new DistributionValidationService(ValidationStore.jdbc(), tracker, resources, Clock.systemUTC());
    }

    // ------------------------------------------------------------------------------------------ validation

    Accepted start(BusinessTransactions transactions, AccessTokens.Identity who, UUID correlation, UUID distributionId) {
        RecipientService.requireIdentity(who, correlation);
        Objects.requireNonNull(distributionId, "distribution");
        requireRecentMfa(who);
        UUID organization = who.organization();
        var read = Operations.run(transactions, "lecture avant validation", db -> {
            var source = store.source(db, organization, distributionId)
                    .orElseThrow(() -> new DistributionException(Reason.NOT_FOUND, "distribution absente"));
            if (source.state() != DistributionState.PENDING) {
                throw new DistributionException(Reason.CONFLICT, "distribution plus PENDING");
            }
            if (source.preparedBy().equals(who.subject())) {
                return new Read(source, null, true);
            }
            return new Read(source, store.schema(db, organization, source.datasetId(), source.schemaVersion())
                    .orElse(null), false);
        });
        if (read.sameActor()) {
            // Quatre yeux (SR-AUZ-03) : refus du service, audité dans sa propre transaction.
            Operations.run(transactions, "audit d'un refus de validation", db -> {
                store.audit(db, who, Event.ACCESS_DENIED, distributionId, correlation);
                return null;
            });
            throw new DistributionException(Reason.FORBIDDEN, "le validateur est le préparateur");
        }
        var source = read.source();
        if (!source.protectionFound() || read.schema() == null
                || !DatasetProtectionService.KNOWN_SCHEME_VERSIONS.contains(source.schemeVersion())) {
            LOG.log(System.Logger.Level.ERROR, "Distribution {0} : protection ou schéma incohérent", distributionId);
            throw new DistributionException(Reason.UNAVAILABLE, "source incohérente (intégrité)");
        }
        DatasetSchema schema;
        try {
            schema = ImportConfigParser.toQimSchema(read.schema(), source.datasetId());
        } catch (SchemaException refused) {
            LOG.log(System.Logger.Level.ERROR, "Distribution {0} : schéma enregistré refusé", distributionId);
            throw new DistributionException(Reason.UNAVAILABLE, "schéma refusé (intégrité)");
        }
        UUID attempt = UUID.randomUUID();
        switch (tracker.tryStart(organization, distributionId, attempt)) {
            case DISTRIBUTION_BUSY -> throw new DistributionException(Reason.CONFLICT, "validation déjà en cours");
            case LIMIT_REACHED -> throw new DistributionException(Reason.TOO_MANY_REQUESTS, "limiteur de validations plein");
            case STARTED -> { }
        }
        return new Accepted(source, schema, who, correlation, attempt);
    }

    /**
     * Travail asynchrone d'une validation acceptée. Ne lève jamais : le résultat est rendu, journalisé et
     * gardé en mémoire ; le créneau du limiteur est toujours libéré.
     *
     * @return vide en cas de succès, sinon le motif de l'échec
     */
    Optional<Code> run(BusinessTransactions transactions, Accepted accepted) {
        var source = accepted.source();
        if (!tracker.started(source.distributionId(), accepted.attempt())) {
            return Optional.of(Code.UNAVAILABLE);
        }
        var files = new ArrayList<Path>();
        Code failure = null;
        try {
            checkInterrupted();
            var available = resources.get();
            var deadline = clock.instant().plus(available.timeout());
            SigningKey key = Operations.run(transactions, "clé du registre",
                    db -> store.registryKey(db, source.organizationId())).orElseThrow(
                    () -> new ValidationFailure(Code.UNAVAILABLE, "aucune clé REGISTRY active"));
            var signer = available.signer(key);
            List<CopyGenerator.Generated> copies;
            try (var marking = available.markingKey(source)) {
                copies = available.generator().generate(source, accepted.schema(), marking, deadline, clock, files);
            }
            checkInterrupted();
            if (clock.instant().isAfter(deadline)) {
                throw new ValidationFailure(Code.TIMEOUT, "délai dépassé avant la transaction finale");
            }
            commit(transactions, accepted, signer, copies);     // le délai ne s'applique plus
            // Once committed, a diagnostic failure must never trigger file cleanup.
            try {
                LOG.log(System.Logger.Level.INFO, "Distribution {0} validée : {1} copie(s)",
                        source.distributionId(), copies.size());
            } catch (RuntimeException ignored) {
                // The transactional audit is already committed.
            }
        } catch (MarkingRefusedException refused) {
            if (DatasetProtectionService.DETERMINISTIC.contains(refused.code())) {
                failure = fail(transactions, accepted);
            } else {
                failure = Code.INTEGRITY;           // SOURCE_NOT_PROTECTED, SOURCE_CHANGED
            }
            log(source, failure, refused.code().name());
        } catch (ValidationFailure stopped) {
            failure = stopped.code();
            log(source, failure, stopped.getMessage());
        } catch (SegmentedAeadStore.CorruptedContentException | CsvRejectedException corrupted) {
            failure = Code.INTEGRITY;
            log(source, failure, corrupted.getClass().getSimpleName());
        } catch (RuntimeException | IOException | GeneralSecurityException unavailable) {
            failure = Code.UNAVAILABLE;
            log(source, failure, unavailable.getClass().getSimpleName());
        } finally {
            try {
                if (failure != null && failure != Code.OUTCOME_UNKNOWN) {
                    files.forEach(DistributionValidationService::deleteQuietly);
                }
            } finally {
                tracker.finish(source.distributionId(), accepted.attempt(), Optional.ofNullable(failure));
            }
        }
        return Optional.ofNullable(failure);
    }

    static void checkInterrupted() {
        if (Thread.currentThread().isInterrupted()) {
            throw new ValidationFailure(Code.UNAVAILABLE, "validation interrupted");
        }
    }

    private void commit(BusinessTransactions transactions, Accepted accepted, RegistrySigner signer,
                        List<CopyGenerator.Generated> copies) {
        var source = accepted.source();
        var who = accepted.who();
        try {
            transactions.run(db -> {
                for (var generated : copies) {
                    store.insertCopy(db, generated.copy());
                }
                for (var generated : copies) {
                    RegistryEntry entry = store.appendCopy(db, source.organizationId(), generated.copy().id(),
                            who.subject());
                    store.insertSignature(db, entry, signer.keyId(), signer.sign(entry));
                }
                if (!store.markValidated(db, source.organizationId(), source.distributionId(), who.subject())) {
                    throw new ValidationFailure(Code.REFUSED, "distribution plus PENDING");
                }
                store.audit(db, who, Event.DISTRIBUTION_VALIDATED, source.distributionId(), accepted.correlation());
                return null;
            });
        } catch (BusinessTransactions.Denied denied) {
            throw new ValidationFailure(Code.REFUSED, "access denied", denied);
        } catch (ValidationFailure refused) {
            throw refused;
        } catch (BusinessTransactions.OutcomeUnknownException uncertain) {
            throw new ValidationFailure(Code.OUTCOME_UNKNOWN, "issue de la transaction inconnue", uncertain);
        } catch (SQLException refused) {
            throw new ValidationFailure(REFUSED_BY_DATABASE.contains(refused.getSQLState()) ? Code.REFUSED
                    : Code.UNAVAILABLE, "transaction refusée (SQLSTATE " + refused.getSQLState() + ")", refused);
        } catch (Exception unavailable) {
            throw new ValidationFailure(Code.UNAVAILABLE, "transaction impossible", unavailable);
        }
    }

    /** Refus déterministe du moteur : PENDING -> FAILED (TOLERANCE_EXCEEDED, ended_by NULL) et audit. */
    private Code fail(BusinessTransactions transactions, Accepted accepted) {
        var source = accepted.source();
        try {
            Operations.run(transactions, "échec d'une validation", db -> {
                if (store.markFailed(db, source.organizationId(), source.distributionId(), "TOLERANCE_EXCEEDED")) {
                    store.audit(db, accepted.who(), Event.DISTRIBUTION_FAILED, source.distributionId(),
                            accepted.correlation());
                }
                return null;
            });
            return Code.TOLERANCE_EXCEEDED;
        } catch (DistributionException unavailable) {
            return Code.UNAVAILABLE;
        }
    }

    private static void log(ValidationSource source, Code failure, String detail) {
        var level = failure == Code.TOLERANCE_EXCEEDED || failure == Code.REFUSED || failure == Code.TIMEOUT
                ? System.Logger.Level.WARNING : System.Logger.Level.ERROR;
        LOG.log(level, "Validation de la distribution {0} en échec : {1} ({2})", source.distributionId(), failure, detail);
    }

    private static void deleteQuietly(Path file) {
        try {
            Files.deleteIfExists(file);
        } catch (IOException ignored) {
            LOG.log(System.Logger.Level.ERROR, "Fichier de copie non supprimé : {0}", file.getFileName());
        }
    }

    // ------------------------------------------------------------------------------------------ révocation

    /**
     * VALIDATED -> REVOKED : entrée DISTRIBUTION_REVOKED, sa signature, REVOKED, audit
     * {@code DISTRIBUTION_REVOKED}, dans une transaction. Les copies déjà obtenues hors de la plateforme ne
     * sont pas « reprises » ; les nouveaux téléchargements sont refusés.
     */
    void revoke(BusinessTransactions transactions, AccessTokens.Identity who, UUID correlation, UUID distributionId) {
        RecipientService.requireIdentity(who, correlation);
        Objects.requireNonNull(distributionId, "distribution");
        requireRecentMfa(who);
        UUID organization = who.organization();
        SigningKey key = Operations.run(transactions, "lecture avant révocation", db -> {
            var source = store.source(db, organization, distributionId)
                    .orElseThrow(() -> new DistributionException(Reason.NOT_FOUND, "distribution absente"));
            if (source.state() != DistributionState.VALIDATED) {
                throw new DistributionException(Reason.CONFLICT, "distribution non VALIDATED");
            }
            return store.registryKey(db, organization).orElseThrow(
                    () -> new DistributionException(Reason.UNAVAILABLE, "aucune clé REGISTRY active"));
        });
        RegistrySigner signer;
        try {
            signer = resources.get().signer(key);
        } catch (IOException | GeneralSecurityException unavailable) {
            throw new DistributionException(Reason.UNAVAILABLE, "clé du registre indisponible", unavailable);
        }
        Operations.run(transactions, "révocation d'une distribution", db -> {
            RegistryEntry entry;
            try {
                entry = store.appendRevocation(db, organization, distributionId, who.subject());
            } catch (SQLException refused) {
                throw switch (String.valueOf(refused.getSQLState())) {
                    case "42501" -> new DistributionException(Reason.FORBIDDEN, "révocation refusée (SQLSTATE 42501)");
                    case "23514" -> new DistributionException(Reason.CONFLICT, "révocation refusée (SQLSTATE 23514)");
                    default -> refused;
                };
            }
            store.insertSignature(db, entry, signer.keyId(), signer.sign(entry));
            if (!store.markRevoked(db, organization, distributionId, who.subject())) {
                throw new DistributionException(Reason.CONFLICT, "distribution plus VALIDATED");
            }
            store.audit(db, who, Event.DISTRIBUTION_REVOKED, distributionId, correlation);
            return null;
        });
    }

    private void requireRecentMfa(AccessTokens.Identity who) {
        if (!who.hasRecentTotp(clock.instant())) {
            throw new DistributionException(Reason.FORBIDDEN, "MFA récente exigée");
        }
    }
}
