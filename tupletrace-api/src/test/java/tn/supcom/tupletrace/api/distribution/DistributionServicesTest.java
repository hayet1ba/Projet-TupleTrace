package tn.supcom.tupletrace.api.distribution;

import org.junit.jupiter.api.Test;
import tn.supcom.tupletrace.api.AuditTrail;
import tn.supcom.tupletrace.api.dataset.BusinessTransactions;
import tn.supcom.tupletrace.api.distribution.DistributionException.Reason;
import tn.supcom.tupletrace.domain.distribution.Distribution;
import tn.supcom.tupletrace.domain.distribution.DistributionState;
import tn.supcom.tupletrace.domain.distribution.NewDistribution;
import tn.supcom.tupletrace.domain.distribution.NewRecipient;
import tn.supcom.tupletrace.domain.distribution.PlannedRecipient;
import tn.supcom.tupletrace.domain.distribution.Recipient;
import tn.supcom.tupletrace.domain.distribution.RecipientStatus;
import tn.supcom.tupletrace.domain.distribution.jdbc.DistributionRepository;
import tn.supcom.tupletrace.security.AccessTokens;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

/** Logique des services de destinataires et de préparation, sur une base en mémoire. */
class DistributionServicesTest {
    private static final String JSON = "application/json";
    private static final Instant NOW = Instant.parse("2026-12-02T10:00:00Z");

    private final UUID org = UUID.randomUUID();
    private final UUID otherOrg = UUID.randomUUID();
    private final UUID manager = UUID.randomUUID();
    private final UUID destinataire = UUID.randomUUID();
    private final UUID correlation = UUID.randomUUID();
    private final MemoryStore store = new MemoryStore();
    private final Transactions transactions = new Transactions(store);
    private final RecipientService recipients = new RecipientService(store, Clock.fixed(NOW, ZoneOffset.UTC));
    private final DistributionPreparationService distributions = new DistributionPreparationService(store);

    /** Base en mémoire, filtrée par organisation ; chaque opération est notée « n° de transaction : opération ». */
    static final class MemoryStore implements DistributionStore {
        final Map<UUID, Recipient> recipients = new LinkedHashMap<>();
        final Map<UUID, DistributionRepository.Target> datasets = new LinkedHashMap<>();
        final Map<UUID, UUID> datasetOrganization = new LinkedHashMap<>();
        final Map<UUID, Distribution> distributions = new LinkedHashMap<>();
        final Map<UUID, List<PlannedRecipient>> plans = new LinkedHashMap<>();
        final List<String> operations = new ArrayList<>();
        String failRecipientInsert;
        String failDistributionInsert;
        String failPlanInsert;
        String failCancel;
        int transaction;

        void note(String operation) {
            operations.add(transaction + ":" + operation);
        }

        @Override
        public void insertRecipient(Connection db, NewRecipient recipient) throws SQLException {
            note("insert recipient");
            if (failRecipientInsert != null) {
                throw new SQLException("refus simulé", failRecipientInsert);
            }
            recipients.put(recipient.id(), new Recipient(recipient.id(), recipient.organizationId(), recipient.userId(),
                    "dest@example.invalid", recipient.purpose(), recipient.validUntil(), RecipientStatus.ACTIVE, NOW));
        }

        @Override
        public Optional<Recipient> recipient(Connection db, UUID organization, UUID recipient) {
            return Optional.ofNullable(recipients.get(recipient)).filter(r -> r.organizationId().equals(organization));
        }

        @Override
        public List<Recipient> recipients(Connection db, UUID organization) {
            return recipients.values().stream().filter(r -> r.organizationId().equals(organization)).toList();
        }

        @Override
        public boolean revokeRecipient(Connection db, UUID organization, UUID id) {
            note("revoke recipient");
            var current = recipient(db, organization, id);
            if (current.isEmpty() || current.get().status() != RecipientStatus.ACTIVE) {
                return false;
            }
            var r = current.get();
            recipients.put(id, new Recipient(r.id(), r.organizationId(), r.userId(), r.email(), r.purpose(),
                    r.validUntil(), RecipientStatus.REVOKED, r.createdAt()));
            return true;
        }

        @Override
        public Optional<DistributionRepository.Target> target(Connection db, UUID organization, UUID dataset) {
            return Optional.ofNullable(datasets.get(dataset)).filter(t -> organization.equals(datasetOrganization.get(dataset)));
        }

        @Override
        public void insertDistribution(Connection db, NewDistribution d) throws SQLException {
            note("insert distribution");
            if (failDistributionInsert != null) {
                throw new SQLException("refus simulé", failDistributionInsert);
            }
            distributions.put(d.id(), new Distribution(d.id(), d.organizationId(), d.datasetId(), "jeu.csv",
                    DistributionState.PENDING, null, d.preparedBy(), NOW, null, null, null, d.recipients().size()));
        }

        @Override
        public void insertPlannedRecipients(Connection db, NewDistribution d) throws SQLException {
            note("insert plans");
            if (failPlanInsert != null) {
                throw new SQLException("refus simulé", failPlanInsert);
            }
            plans.put(d.id(), d.recipients().stream()
                    .map(p -> new PlannedRecipient(p.recipientId(), UUID.randomUUID(), "x@example.invalid", p.quota())).toList());
        }

        @Override
        public Optional<Distribution> distribution(Connection db, UUID organization, UUID id) {
            return Optional.ofNullable(distributions.get(id)).filter(d -> d.organizationId().equals(organization));
        }

        @Override
        public List<Distribution> distributions(Connection db, UUID organization) {
            return distributions.values().stream().filter(d -> d.organizationId().equals(organization)).toList();
        }

        @Override
        public List<PlannedRecipient> plannedRecipients(Connection db, UUID organization, UUID id) {
            return plans.getOrDefault(id, List.of());
        }

        @Override
        public boolean cancel(Connection db, UUID organization, UUID id, UUID actor) throws SQLException {
            note("cancel");
            if (failCancel != null) {
                throw new SQLException("refus simulé", failCancel);
            }
            var current = distribution(db, organization, id);
            if (current.isEmpty() || current.get().state() != DistributionState.PENDING) {
                return false;
            }
            var d = current.get();
            distributions.put(id, new Distribution(d.id(), d.organizationId(), d.datasetId(), d.datasetName(),
                    DistributionState.FAILED, "CANCELLED", d.preparedBy(), d.preparedAt(), null, null, NOW,
                    d.recipientCount()));
            return true;
        }

        @Override
        public void audit(Connection db, AccessTokens.Identity who, AuditTrail.Event event, UUID target, UUID correlation) {
            note("audit " + event + " " + target);
        }
    }

    /** Une transaction par appel, notée commit ou rollback. */
    static final class Transactions implements BusinessTransactions {
        private final MemoryStore store;
        boolean failing;

        Transactions(MemoryStore store) {
            this.store = store;
        }

        @Override
        public <T> T run(Work<T> work) throws Exception {
            store.transaction++;
            if (failing) {
                throw new SQLException("base indisponible (test)", "08006");
            }
            try {
                T result = work.run(null);
                store.note("commit");
                return result;
            } catch (Exception failure) {
                store.note("rollback");
                throw failure;
            }
        }
    }

    private AccessTokens.Identity who(UUID organization, String scope) {
        return new AccessTokens.Identity(manager, UUID.randomUUID(), NOW.plusSeconds(300), organization, null, scope);
    }

    private static ByteArrayInputStream body(String json) {
        return new ByteArrayInputStream(json.getBytes(StandardCharsets.UTF_8));
    }

    private Recipient register(UUID organization) {
        return recipients.register(transactions, who(organization, "recipients:manage"), correlation, JSON,
                body("{\"userId\": \"" + destinataire + "\", \"purpose\": \"Étude\", \"validUntil\": \"2027-01-01T00:00:00Z\"}"));
    }

    private Reason refusal(Runnable call) {
        return assertThrows(DistributionException.class, call::run).reason();
    }

    // ------------------------------------------------------------------ destinataires

    @Test
    void aRecipientIsRegisteredForTheCallerOrganizationAndAuditedInTheSameTransaction() {
        var created = register(org);
        assertEquals(org, created.organizationId(), "organisation issue du jeton");
        assertEquals(destinataire, created.userId());
        assertEquals(List.of("1:insert recipient", "1:audit RECIPIENT_REGISTERED " + created.id(), "1:commit"),
                store.operations);
    }

    @Test
    void anIneligibleAccountGivesOneUniform422AndAnActiveProfileGives409() {
        for (var state : new String[] {"42501", "23503", "23514"}) {
            store.failRecipientInsert = state;
            assertEquals(Reason.UNPROCESSABLE, refusal(() -> register(org)), state);
        }
        store.failRecipientInsert = "23505";
        assertEquals(Reason.CONFLICT, refusal(() -> register(org)));
        store.failRecipientInsert = "08006";
        assertEquals(Reason.UNAVAILABLE, refusal(() -> register(org)), "panne : 503");
        assertFalse(store.operations.stream().anyMatch(o -> o.contains("audit")), "un refus n'est pas audité");
        assertTrue(store.operations.stream().filter(o -> o.endsWith("rollback")).count() >= 5);
    }

    @Test
    void anotherOrganizationNeverSeesNorRevokesTheProfile() {
        var created = register(org);
        var foreigner = who(otherOrg, "recipients:manage");
        assertEquals(Reason.NOT_FOUND, refusal(() -> recipients.get(transactions, foreigner, created.id())));
        assertEquals(Reason.NOT_FOUND, refusal(() -> recipients.revoke(transactions, foreigner, correlation, created.id())));
        assertEquals(List.of(), recipients.list(transactions, foreigner));
        assertEquals(Reason.NOT_FOUND, refusal(() -> recipients.get(transactions, who(org, "recipients:manage"), UUID.randomUUID())));
        assertEquals(RecipientStatus.ACTIVE, store.recipients.get(created.id()).status());
    }

    @Test
    void revocationIsAuditedOnceThenConflicts() {
        var created = register(org);
        store.operations.clear();
        var revoked = recipients.revoke(transactions, who(org, "recipients:manage"), correlation, created.id());
        assertEquals(RecipientStatus.REVOKED, revoked.status());
        assertEquals(List.of("2:revoke recipient", "2:audit RECIPIENT_REVOKED " + created.id(), "2:commit"), store.operations);
        assertEquals(Reason.CONFLICT, refusal(() -> recipients.revoke(transactions, who(org, "recipients:manage"),
                correlation, created.id())));
    }

    // ------------------------------------------------------------------ distributions

    private UUID protectedDataset(UUID organization, boolean isProtected) {
        UUID dataset = UUID.randomUUID();
        store.datasets.put(dataset, new DistributionRepository.Target(dataset, isProtected ? UUID.randomUUID() : null));
        store.datasetOrganization.put(dataset, organization);
        return dataset;
    }

    private DistributionPreparationService.Detail prepare(UUID organization, UUID dataset) {
        return distributions.prepare(transactions, who(organization, "distributions:prepare"), correlation, JSON,
                body("{\"datasetId\": \"" + dataset + "\", \"recipients\": [{\"recipientId\": \"" + UUID.randomUUID()
                        + "\", \"quota\": 2}]}"));
    }

    @Test
    void aDistributionIsPreparedOnTheProtectedVersionAndAudited() {
        UUID dataset = protectedDataset(org, true);
        var detail = prepare(org, dataset);
        var distribution = detail.distribution();
        assertEquals(DistributionState.PENDING, distribution.state());
        assertEquals(manager, distribution.preparedBy(), "préparateur issu du jeton");
        assertEquals(1, detail.recipients().size());
        assertEquals(2, detail.recipients().getFirst().quota());
        assertEquals(List.of("1:insert distribution", "1:insert plans",
                "1:audit DISTRIBUTION_PREPARED " + distribution.id(), "1:commit"), store.operations);
    }

    @Test
    void preparationRefusalsAreUniformAndNeverAudited() {
        assertEquals(Reason.NOT_FOUND, refusal(() -> prepare(org, UUID.randomUUID())), "jeu inconnu");
        assertEquals(Reason.NOT_FOUND, refusal(() -> prepare(org, protectedDataset(otherOrg, true))), "jeu d'une autre organisation");
        assertEquals(Reason.CONFLICT, refusal(() -> prepare(org, protectedDataset(org, false))), "jeu non protégé");
        UUID dataset = protectedDataset(org, true);
        store.failDistributionInsert = "42501";
        assertEquals(Reason.FORBIDDEN, refusal(() -> prepare(org, dataset)), "préparateur refusé par la base");
        store.failDistributionInsert = null;
        for (var state : new String[] {"42501", "23503", "23514"}) {
            store.failPlanInsert = state;
            assertEquals(Reason.UNPROCESSABLE, refusal(() -> prepare(org, dataset)), state);
        }
        store.failPlanInsert = "57014";
        assertEquals(Reason.UNAVAILABLE, refusal(() -> prepare(org, dataset)));
        assertFalse(store.operations.stream().anyMatch(o -> o.contains("audit")));
    }

    /**
     * Une validation est en cours : l'autre organisation reçoit 404 (comme pour une distribution absente),
     * jamais 409, sinon elle apprendrait que la distribution existe ; la sienne reçoit 409. Rien n'est écrit.
     */
    @Test
    void aRunningValidationIsRevealedOnlyToTheOwnOrganization() {
        UUID id = prepare(org, protectedDataset(org, true)).distribution().id();
        store.operations.clear();
        assertEquals(Reason.NOT_FOUND, refusal(() -> distributions.cancel(transactions,
                who(otherOrg, "distributions:prepare"), correlation, id, running -> true)));
        assertEquals(Reason.NOT_FOUND, refusal(() -> distributions.cancel(transactions,
                who(org, "distributions:prepare"), correlation, UUID.randomUUID(), running -> true)));
        assertEquals(Reason.CONFLICT, refusal(() -> distributions.cancel(transactions,
                who(org, "distributions:prepare"), correlation, id, running -> running.equals(id))));
        assertFalse(store.operations.stream().anyMatch(o -> o.contains("cancel") || o.contains("audit")),
                "ni annulation ni audit : " + store.operations);
        assertEquals(DistributionState.PENDING, distributions.get(transactions, who(org, "distributions:prepare"), id)
                .distribution().state());
    }

    @Test
    void cancellationOnlyFromPendingAndOnlyInTheOrganization() {
        var detail = prepare(org, protectedDataset(org, true));
        UUID id = detail.distribution().id();
        var gestionnaire = who(org, "distributions:prepare");
        assertEquals(Reason.NOT_FOUND, refusal(() -> distributions.cancel(transactions, who(otherOrg, "distributions:prepare"),
                correlation, id)));
        assertEquals(Reason.NOT_FOUND, refusal(() -> distributions.get(transactions, who(otherOrg, "distributions:validate"), id)));
        assertEquals(List.of(), distributions.list(transactions, who(otherOrg, "distributions:validate")));
        store.operations.clear();
        var cancelled = distributions.cancel(transactions, gestionnaire, correlation, id);
        assertEquals(DistributionState.FAILED, cancelled.distribution().state());
        assertEquals("CANCELLED", cancelled.distribution().failureCode());
        assertTrue(store.operations.contains(store.transaction + ":audit DISTRIBUTION_FAILED " + id));
        assertEquals(Reason.CONFLICT, refusal(() -> distributions.cancel(transactions, gestionnaire, correlation, id)));
        store.failCancel = "42501";
        var other = prepare(org, protectedDataset(org, true)).distribution().id();
        assertEquals(Reason.FORBIDDEN, refusal(() -> distributions.cancel(transactions, gestionnaire, correlation, other)));
        assertEquals(1, distributions.list(transactions, who(org, "distributions:validate")).stream()
                .filter(d -> d.state() == DistributionState.PENDING).count());
    }

    @Test
    void anUnavailableDatabaseGives503() {
        transactions.failing = true;
        assertEquals(Reason.UNAVAILABLE, refusal(() -> recipients.list(transactions, who(org, "recipients:manage"))));
        assertEquals(Reason.UNAVAILABLE, refusal(() -> distributions.list(transactions, who(org, "distributions:prepare"))));
    }
}
