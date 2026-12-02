package tn.supcom.tupletrace.api.distribution;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import tn.supcom.tupletrace.api.dataset.BusinessTransactions;
import tn.supcom.tupletrace.api.dataset.JsonText;
import tn.supcom.tupletrace.api.distribution.DistributionException.Reason;
import tn.supcom.tupletrace.domain.dataset.AttributeRole;
import tn.supcom.tupletrace.domain.dataset.DataType;
import tn.supcom.tupletrace.domain.dataset.DatasetAttribute;
import tn.supcom.tupletrace.domain.dataset.DatasetSchemaDefinition;
import tn.supcom.tupletrace.domain.dataset.NewDataset;
import tn.supcom.tupletrace.domain.dataset.NewDatasetVersion;
import tn.supcom.tupletrace.domain.dataset.Sha256Digest;
import tn.supcom.tupletrace.domain.dataset.VersionKind;
import tn.supcom.tupletrace.domain.dataset.jdbc.DatasetRepository;
import tn.supcom.tupletrace.domain.dataset.jdbc.DatasetVersionRepository;
import tn.supcom.tupletrace.domain.distribution.DistributionState;
import tn.supcom.tupletrace.domain.distribution.RecipientStatus;
import tn.supcom.tupletrace.security.AccessTokens;

import java.io.ByteArrayInputStream;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Destinataires et préparation sur la base PostgreSQL 17 jetable du profil postgres-it : services réels,
 * dépôts réels, AuditTrail réel, déclencheurs V14, compte tt_app. Seule la UserTransaction de WildFly
 * est remplacée par une transaction JDBC équivalente.
 *
 * <p>Non couvert ici (il faudrait WildFly) : scopes et rôles refusés avant la ressource (web.xml,
 * AccountAuthentication) ; voir OAuthHttpsChecks et DistributionResourcesTest.
 */
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class DistributionPreparationIT {
    private static final String JSON = "application/json";
    private static final int DESTINATAIRES = 32;

    private final String url = required("TT_JDBC_URL");
    private final String migrationPassword = required("TT_MIGRATION_PASSWORD");
    private final String appPassword = required("TT_APP_PASSWORD");
    private final RecipientService recipients = RecipientService.create();
    private final DistributionPreparationService distributions = DistributionPreparationService.create();

    private UUID orgA;
    private UUID orgB;
    private UUID managerA;
    private UUID ownerA;
    private UUID plainA;
    private UUID managerB;
    private UUID destB;
    private final List<UUID> destA = new ArrayList<>();

    private static String required(String name) {
        var value = System.getenv(name);
        if (value == null || value.isBlank()) {
            throw new IllegalStateException("Variable requise : " + name);
        }
        return value;
    }

    private Connection migrator() throws SQLException {
        return DriverManager.getConnection(url, "tt_migrator", migrationPassword);
    }

    private Connection application() throws SQLException {
        return DriverManager.getConnection(url, "tt_app", appPassword);
    }

    /** Équivalent JDBC de JtaBusinessTransactions. */
    private final class JdbcTransactions implements BusinessTransactions {
        @Override
        public <T> T run(Work<T> work) throws Exception {
            try (var connection = application()) {
                connection.setAutoCommit(false);
                try {
                    T result = work.run(connection);
                    connection.commit();
                    return result;
                } finally {
                    if (!connection.getAutoCommit()) {
                        connection.rollback(); // sans effet après un commit réussi
                    }
                }
            }
        }
    }

    private final BusinessTransactions transactions = new JdbcTransactions();

    private static String scalar(Connection connection, String sql, Object... values) throws SQLException {
        try (var query = connection.prepareStatement(sql)) {
            for (int i = 0; i < values.length; i++) {
                query.setObject(i + 1, values[i]);
            }
            try (var rows = query.executeQuery()) {
                assertTrue(rows.next(), sql);
                return rows.getString(1);
            }
        }
    }

    private String asMigrator(String sql, Object... values) throws SQLException {
        try (var db = migrator()) {
            return scalar(db, sql, values);
        }
    }

    private static UUID user(Connection db, UUID organization, String status, String... roles) throws SQLException {
        UUID id = UUID.fromString(scalar(db, "INSERT INTO tt.app_user(organization_id,email,status) VALUES (?,?,?) RETURNING id",
                organization, "prep-" + UUID.randomUUID() + "@example.invalid", status));
        for (var role : roles) {
            try (var insert = db.prepareStatement("INSERT INTO tt.role_assignment(organization_id,user_id,role_name) VALUES (?,?,?)")) {
                insert.setObject(1, organization);
                insert.setObject(2, id);
                insert.setString(3, role);
                insert.execute();
            }
        }
        return id;
    }

    /** Événements d'audit d'une requête : « TYPE organisation acteur cible ». */
    private List<String> auditOf(UUID correlation) throws SQLException {
        try (var db = migrator(); var query = db.prepareStatement("""
                SELECT event_type, organization_id, actor_id, target_id FROM tt.audit_event
                WHERE correlation_id = ? ORDER BY sequence_no""")) {
            query.setObject(1, correlation);
            try (var rows = query.executeQuery()) {
                var events = new ArrayList<String>();
                while (rows.next()) {
                    events.add(rows.getString(1) + " " + rows.getString(2) + " " + rows.getString(3) + " "
                            + rows.getString(4));
                }
                return events;
            }
        }
    }

    private static AccessTokens.Identity identity(UUID organization, UUID subject, String scope) {
        return new AccessTokens.Identity(subject, UUID.randomUUID(), Instant.now().plusSeconds(300), organization,
                null, scope);
    }

    private static ByteArrayInputStream body(String json) {
        return new ByteArrayInputStream(json.getBytes(StandardCharsets.UTF_8));
    }

    private static String recipientJson(UUID user) {
        return "{\"userId\": \"" + user + "\", \"purpose\": \"Étude de calibration\", \"validUntil\": \""
                + Instant.now().plus(30, ChronoUnit.DAYS).truncatedTo(ChronoUnit.SECONDS) + "\"}";
    }

    private UUID register(UUID organization, UUID manager, UUID user, UUID correlation) {
        return recipients.register(transactions, identity(organization, manager, "recipients:manage"), correlation, JSON,
                body(recipientJson(user))).id();
    }

    private static byte[] randomBytes() {
        var bytes = new byte[32];
        new SecureRandom().nextBytes(bytes);
        return bytes;
    }

    /** Jeu de l'organisation, avec (ou sans) une version PROTECTED. */
    private UUID dataset(UUID organization, UUID author, boolean withProtectedVersion) throws SQLException {
        var datasets = new DatasetRepository();
        var versions = new DatasetVersionRepository();
        try (var db = application()) {
            db.setAutoCommit(false);
            UUID id = UUID.randomUUID();
            datasets.insert(db, new NewDataset(id, organization, "prep-" + id + ".csv", author));
            datasets.insertSchema(db, organization, id, new DatasetSchemaDefinition(1, List.of(
                    new DatasetAttribute(1, "id", DataType.INTEGER, null, null, AttributeRole.CLE, BigDecimal.ZERO, null),
                    new DatasetAttribute(2, "t", DataType.DECIMAL, 5, 2, AttributeRole.ELIGIBLE,
                            new BigDecimal("0.05"), new BigDecimal("0.01")))));
            var original = new NewDatasetVersion(UUID.randomUUID(), organization, id, 1, 1, VersionKind.ORIGINAL, null,
                    10, Sha256Digest.of(randomBytes()), UUID.randomUUID(), 1, 1, author);
            versions.insert(db, original);
            if (withProtectedVersion) {
                versions.insert(db, new NewDatasetVersion(UUID.randomUUID(), organization, id, 2, 1, VersionKind.PROTECTED,
                        original.id(), 10, Sha256Digest.of(randomBytes()), UUID.randomUUID(), 1, 1, author));
            }
            db.commit();
            return id;
        }
    }

    private static String preparationJson(UUID dataset, List<UUID> recipientIds) {
        var plans = new StringBuilder();
        for (int i = 0; i < recipientIds.size(); i++) {
            plans.append(i == 0 ? "" : ", ").append("{\"recipientId\": \"").append(recipientIds.get(i))
                    .append("\", \"quota\": ").append(1 + i % 10).append('}');
        }
        return "{\"datasetId\": \"" + dataset + "\", \"recipients\": [" + plans + "]}";
    }

    private DistributionPreparationService.Detail prepare(UUID organization, UUID preparer, UUID dataset,
                                                          List<UUID> recipientIds, UUID correlation) {
        return distributions.prepare(transactions, identity(organization, preparer, "distributions:prepare"),
                correlation, JSON, body(preparationJson(dataset, recipientIds)));
    }

    private Reason refusal(Runnable call) {
        return assertThrows(DistributionException.class, call::run).reason();
    }

    @BeforeAll
    void createOrganizations() throws SQLException {
        try (var db = migrator()) {
            assertEquals("tt.distribution", scalar(db, "SELECT coalesce(to_regclass('tt.distribution')::text, '')"),
                    "Schéma non migré (V14) : lancer le profil postgres-it depuis la racine");
            db.setAutoCommit(false);
            String org = "INSERT INTO tt.organization(name,status) VALUES (?, 'ACTIVE') RETURNING id";
            orgA = UUID.fromString(scalar(db, org, "Préparation A"));
            orgB = UUID.fromString(scalar(db, org, "Préparation B"));
            managerA = user(db, orgA, "ACTIVE", "GESTIONNAIRE");
            ownerA = user(db, orgA, "ACTIVE", "PROPRIETAIRE");
            plainA = user(db, orgA, "ACTIVE");
            for (int i = 0; i < DESTINATAIRES; i++) {
                destA.add(user(db, orgA, "ACTIVE", "DESTINATAIRE"));
            }
            managerB = user(db, orgB, "ACTIVE", "GESTIONNAIRE");
            destB = user(db, orgB, "ACTIVE", "DESTINATAIRE");
            db.commit();
        }
    }

    // ------------------------------------------------------------------ destinataires

    @Test
    void aRecipientIsRegisteredReadAndRevokedWithinItsOrganization() throws SQLException {
        UUID person;
        try (var db = migrator()) {
            person = user(db, orgA, "ACTIVE", "DESTINATAIRE");
        }
        UUID correlation = UUID.randomUUID();
        UUID id = register(orgA, managerA, person, correlation);
        assertEquals(List.of("RECIPIENT_REGISTERED " + orgA + " " + managerA + " " + id), auditOf(correlation));

        var manager = identity(orgA, managerA, "recipients:manage");
        var read = recipients.get(transactions, manager, id);
        assertEquals(person, read.userId());
        assertEquals(RecipientStatus.ACTIVE, read.status());
        assertTrue(read.email().endsWith("@example.invalid"));
        assertTrue(recipients.list(transactions, manager).stream().anyMatch(r -> r.id().equals(id)));

        var foreigner = identity(orgB, managerB, "recipients:manage");
        assertEquals(Reason.NOT_FOUND, refusal(() -> recipients.get(transactions, foreigner, id)));
        assertEquals(Reason.NOT_FOUND, refusal(() -> recipients.revoke(transactions, foreigner, UUID.randomUUID(), id)));
        assertTrue(recipients.list(transactions, foreigner).stream().noneMatch(r -> r.id().equals(id)));

        assertEquals(Reason.CONFLICT, refusal(() -> register(orgA, managerA, person, UUID.randomUUID())), "déjà actif");
        UUID revocation = UUID.randomUUID();
        assertEquals(RecipientStatus.REVOKED, recipients.revoke(transactions, manager, revocation, id).status());
        assertEquals(List.of("RECIPIENT_REVOKED " + orgA + " " + managerA + " " + id), auditOf(revocation));
        assertEquals(Reason.CONFLICT, refusal(() -> recipients.revoke(transactions, manager, UUID.randomUUID(), id)));
        assertNotEquals(id, register(orgA, managerA, person, UUID.randomUUID()), "nouveau profil après révocation");
    }

    @Test
    void anIneligibleAccountIsRefusedWithoutAuditNorRow() throws SQLException {
        UUID suspended;
        try (var db = migrator()) {
            suspended = user(db, orgA, "SUSPENDED", "DESTINATAIRE");
        }
        long before = Long.parseLong(asMigrator("SELECT count(*) FROM tt.recipient WHERE organization_id = ?", orgA));
        for (var account : List.of(plainA, ownerA, suspended, destB, UUID.randomUUID())) {
            UUID correlation = UUID.randomUUID();
            assertEquals(Reason.UNPROCESSABLE, refusal(() -> register(orgA, managerA, account, correlation)), account.toString());
            assertEquals(List.of(), auditOf(correlation));
        }
        assertEquals(before, Long.parseLong(asMigrator("SELECT count(*) FROM tt.recipient WHERE organization_id = ?", orgA)));
    }

    // ------------------------------------------------------------------ distributions

    @Test
    void aDistributionIsPreparedOnTheProtectedVersionThenCancelled() throws SQLException {
        UUID dataset = dataset(orgA, ownerA, true);
        var profiles = List.of(register(orgA, managerA, destA.get(0), UUID.randomUUID()),
                register(orgA, managerA, destA.get(1), UUID.randomUUID()));
        UUID correlation = UUID.randomUUID();
        var detail = prepare(orgA, managerA, dataset, profiles, correlation);
        var distribution = detail.distribution();
        assertEquals(DistributionState.PENDING, distribution.state());
        assertEquals(managerA, distribution.preparedBy());
        assertEquals(2, distribution.recipientCount());
        assertEquals(List.of(1, 2), detail.recipients().stream().map(r -> r.quota()).sorted().toList());
        assertEquals(List.of("DISTRIBUTION_PREPARED " + orgA + " " + managerA + " " + distribution.id()), auditOf(correlation));
        assertEquals("PROTECTED", asMigrator("SELECT v.kind FROM tt.distribution d JOIN tt.dataset_version v"
                + " ON v.id = d.version_id WHERE d.id = ?", distribution.id()), "jamais l'original (SR-CON-02)");

        // Lecture par le propriétaire (scope de validation), invisible pour une autre organisation.
        var owner = identity(orgA, ownerA, "distributions:validate");
        assertEquals(detail.recipients(), distributions.get(transactions, owner, distribution.id()).recipients());
        assertTrue(distributions.list(transactions, owner).stream().anyMatch(d -> d.id().equals(distribution.id())));
        var foreigner = identity(orgB, managerB, "distributions:prepare");
        assertEquals(Reason.NOT_FOUND, refusal(() -> distributions.get(transactions, foreigner, distribution.id())));
        assertEquals(Reason.NOT_FOUND, refusal(() -> distributions.cancel(transactions, foreigner, UUID.randomUUID(),
                distribution.id())));
        String json = JsonText.write(DistributionJson.detail(detail));
        for (var internal : new String[] {orgA.toString(), "version", "storage", "sha"}) {
            assertFalse(json.contains(internal), internal);
        }

        UUID cancellation = UUID.randomUUID();
        var cancelled = distributions.cancel(transactions, identity(orgA, managerA, "distributions:prepare"),
                cancellation, distribution.id());
        assertEquals(DistributionState.FAILED, cancelled.distribution().state());
        assertEquals("CANCELLED", cancelled.distribution().failureCode());
        assertNotNull(cancelled.distribution().endedAt());
        assertEquals(List.of("DISTRIBUTION_FAILED " + orgA + " " + managerA + " " + distribution.id()), auditOf(cancellation));
        assertEquals(Reason.CONFLICT, refusal(() -> distributions.cancel(transactions,
                identity(orgA, managerA, "distributions:prepare"), UUID.randomUUID(), distribution.id())));
    }

    @Test
    void preparationRefusalsLeaveNoRowAndNoAudit() throws SQLException {
        UUID protectedDataset = dataset(orgA, ownerA, true);
        UUID originalOnly = dataset(orgA, ownerA, false);
        UUID foreignDataset = dataset(orgB, managerB, true);
        UUID profile = register(orgA, managerA, destA.get(2), UUID.randomUUID());
        UUID foreignProfile = register(orgB, managerB, destB, UUID.randomUUID());
        UUID revokedProfile;
        try (var db = migrator()) {
            revokedProfile = register(orgA, managerA, user(db, orgA, "ACTIVE", "DESTINATAIRE"), UUID.randomUUID());
        }
        recipients.revoke(transactions, identity(orgA, managerA, "recipients:manage"), UUID.randomUUID(), revokedProfile);
        long before = Long.parseLong(asMigrator("SELECT count(*) FROM tt.distribution WHERE organization_id = ?", orgA));

        record Case(Reason expected, UUID preparer, UUID dataset, List<UUID> recipients) {}
        for (var c : List.of(
                new Case(Reason.NOT_FOUND, managerA, foreignDataset, List.of(profile)),
                new Case(Reason.NOT_FOUND, managerA, UUID.randomUUID(), List.of(profile)),
                new Case(Reason.CONFLICT, managerA, originalOnly, List.of(profile)),
                new Case(Reason.UNPROCESSABLE, managerA, protectedDataset, List.of(foreignProfile)),
                new Case(Reason.UNPROCESSABLE, managerA, protectedDataset, List.of(profile, revokedProfile)),
                new Case(Reason.UNPROCESSABLE, managerA, protectedDataset, List.of(UUID.randomUUID())),
                new Case(Reason.FORBIDDEN, ownerA, protectedDataset, List.of(profile)))) {   // pas GESTIONNAIRE en base
            UUID correlation = UUID.randomUUID();
            assertEquals(c.expected(), refusal(() -> prepare(orgA, c.preparer(), c.dataset(), c.recipients(), correlation)),
                    c.toString());
            assertEquals(List.of(), auditOf(correlation), c.toString());
        }
        assertEquals(before, Long.parseLong(asMigrator("SELECT count(*) FROM tt.distribution WHERE organization_id = ?", orgA)),
                "aucune distribution partielle");
    }

    @Test
    void atMostThirtyDistinctRecipientsPerDataset() throws SQLException {
        UUID dataset = dataset(orgA, ownerA, true);
        var profiles = new ArrayList<UUID>();
        try (var db = migrator()) {
            for (int i = 0; i < 31; i++) {
                profiles.add(register(orgA, managerA, user(db, orgA, "ACTIVE", "DESTINATAIRE"), UUID.randomUUID()));
            }
        }
        prepare(orgA, managerA, dataset, profiles.subList(0, 20), UUID.randomUUID());
        prepare(orgA, managerA, dataset, profiles.subList(10, 30), UUID.randomUUID());          // 30 distincts
        assertEquals(Reason.UNPROCESSABLE, refusal(() -> prepare(orgA, managerA, dataset,
                List.of(profiles.get(30)), UUID.randomUUID())), "31e destinataire distinct");
        assertDoesNotThrow(() -> prepare(orgA, managerA, dataset, List.of(profiles.get(0)), UUID.randomUUID()),
                "un destinataire déjà compté ne compte pas deux fois");
    }
}
