package tn.supcom.tupletrace.domain.distribution.jdbc;

import tn.supcom.tupletrace.domain.distribution.Distribution;
import tn.supcom.tupletrace.domain.distribution.DistributionState;
import tn.supcom.tupletrace.domain.distribution.NewDistribution;
import tn.supcom.tupletrace.domain.distribution.PlannedRecipient;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;

/**
 * Accès PostgreSQL aux distributions et à leurs destinataires prévus (V14). Connexion fournie par
 * l'appelant, lectures filtrées par organisation, requêtes paramétrées uniquement. Les transitions
 * d'état sont revérifiées par la base (déclencheurs de V14 et V16).
 */
public final class DistributionRepository {
    public static final int MAX_LIST = 1_000;

    /** Jeu de l'organisation et sa dernière version PROTECTED (null si le jeu n'est pas protégé). */
    public record Target(UUID datasetId, UUID protectedVersionId) {}

    private static final String SELECT = """
            SELECT x.id, x.organization_id, x.dataset_id, d.name, x.state, x.failure_code, x.prepared_by,
                   x.prepared_at, x.validated_by, x.validated_at, x.ended_at,
                   (SELECT count(*) FROM tt.distribution_recipient p WHERE p.distribution_id = x.id
                        AND p.organization_id = x.organization_id)
            FROM tt.distribution x
            JOIN tt.dataset d ON d.id = x.dataset_id AND d.organization_id = x.organization_id
            WHERE x.organization_id = ?""";

    /** Le jeu dans cette organisation, avec sa dernière version PROTECTED ; vide s'il n'existe pas ici. */
    public Optional<Target> target(Connection connection, UUID organizationId, UUID datasetId) throws SQLException {
        try (var query = connection.prepareStatement("""
                SELECT d.id, (SELECT v.id FROM tt.dataset_version v
                              WHERE v.organization_id = d.organization_id AND v.dataset_id = d.id AND v.kind = 'PROTECTED'
                              ORDER BY v.version_no DESC LIMIT 1)
                FROM tt.dataset d WHERE d.organization_id = ? AND d.id = ?""")) {
            query.setObject(1, Objects.requireNonNull(organizationId, "organisation"));
            query.setObject(2, Objects.requireNonNull(datasetId, "jeu"));
            try (var rows = query.executeQuery()) {
                return rows.next()
                        ? Optional.of(new Target(rows.getObject(1, UUID.class), rows.getObject(2, UUID.class)))
                        : Optional.empty();
            }
        }
    }

    /** Crée la distribution PENDING puis ses destinataires prévus, sur la connexion de l'appelant. */
    public void insert(Connection connection, NewDistribution distribution) throws SQLException {
        insertDistribution(connection, distribution);
        insertRecipients(connection, distribution);
    }

    /** La ligne de distribution seule (la base vérifie la version PROTECTED et le préparateur). */
    public void insertDistribution(Connection connection, NewDistribution distribution) throws SQLException {
        Objects.requireNonNull(distribution, "distribution");
        try (var insert = connection.prepareStatement("""
                INSERT INTO tt.distribution (id, organization_id, dataset_id, version_id, prepared_by)
                VALUES (?, ?, ?, ?, ?)""")) {
            insert.setObject(1, distribution.id());
            insert.setObject(2, distribution.organizationId());
            insert.setObject(3, distribution.datasetId());
            insert.setObject(4, distribution.versionId());
            insert.setObject(5, distribution.preparedBy());
            insert.executeUpdate();
        }
    }

    /** Les destinataires prévus (la base vérifie chacun et la limite de 30 destinataires par jeu). */
    public void insertRecipients(Connection connection, NewDistribution distribution) throws SQLException {
        Objects.requireNonNull(distribution, "distribution");
        try (var plan = connection.prepareStatement("""
                INSERT INTO tt.distribution_recipient (organization_id, distribution_id, recipient_id, quota)
                VALUES (?, ?, ?, ?)""")) {
            for (var recipient : distribution.recipients()) {
                plan.setObject(1, distribution.organizationId());
                plan.setObject(2, distribution.id());
                plan.setObject(3, recipient.recipientId());
                plan.setShort(4, (short) recipient.quota());
                plan.executeUpdate(); // un par un : chaque ligne passe le déclencheur (limite par jeu)
            }
        }
    }

    public Optional<Distribution> find(Connection connection, UUID organizationId, UUID distributionId)
            throws SQLException {
        try (var query = connection.prepareStatement(SELECT + " AND x.id = ?")) {
            query.setObject(1, Objects.requireNonNull(organizationId, "organisation"));
            query.setObject(2, Objects.requireNonNull(distributionId, "distribution"));
            try (var rows = query.executeQuery()) {
                return rows.next() ? Optional.of(distribution(rows)) : Optional.empty();
            }
        }
    }

    /** Les distributions de l'organisation, de la plus récente à la plus ancienne, au plus {@code limit}. */
    public List<Distribution> list(Connection connection, UUID organizationId, int limit) throws SQLException {
        if (limit < 1 || limit > MAX_LIST) {
            throw new IllegalArgumentException("limite hors de [1, " + MAX_LIST + "]");
        }
        try (var query = connection.prepareStatement(SELECT + " ORDER BY x.prepared_at DESC, x.id LIMIT ?")) {
            query.setObject(1, Objects.requireNonNull(organizationId, "organisation"));
            query.setInt(2, limit);
            try (var rows = query.executeQuery()) {
                var result = new ArrayList<Distribution>();
                while (rows.next()) {
                    result.add(distribution(rows));
                }
                return List.copyOf(result);
            }
        }
    }

    /** Destinataires prévus d'une distribution de l'organisation, dans un ordre stable. */
    public List<PlannedRecipient> recipients(Connection connection, UUID organizationId, UUID distributionId)
            throws SQLException {
        try (var query = connection.prepareStatement("""
                SELECT p.recipient_id, r.user_id, u.email, p.quota
                FROM tt.distribution_recipient p
                JOIN tt.recipient r ON r.id = p.recipient_id AND r.organization_id = p.organization_id
                JOIN tt.app_user u ON u.id = r.user_id AND u.organization_id = r.organization_id
                WHERE p.organization_id = ? AND p.distribution_id = ?
                ORDER BY u.email, p.recipient_id""")) {
            query.setObject(1, Objects.requireNonNull(organizationId, "organisation"));
            query.setObject(2, Objects.requireNonNull(distributionId, "distribution"));
            try (var rows = query.executeQuery()) {
                var result = new ArrayList<PlannedRecipient>();
                while (rows.next()) {
                    result.add(new PlannedRecipient(rows.getObject(1, UUID.class), rows.getObject(2, UUID.class),
                            rows.getString(3), rows.getShort(4)));
                }
                return List.copyOf(result);
            }
        }
    }

    /**
     * Annule une distribution encore PENDING (PENDING -> FAILED, motif CANCELLED, signée par {@code actor}).
     *
     * @return {@code false} si elle n'existe pas dans l'organisation ou n'est plus PENDING
     */
    public boolean cancel(Connection connection, UUID organizationId, UUID distributionId, UUID actor)
            throws SQLException {
        try (var update = connection.prepareStatement("""
                UPDATE tt.distribution SET state = 'FAILED', failure_code = 'CANCELLED', ended_by = ?
                WHERE organization_id = ? AND id = ? AND state = 'PENDING'""")) {
            update.setObject(1, Objects.requireNonNull(actor, "acteur"));
            update.setObject(2, Objects.requireNonNull(organizationId, "organisation"));
            update.setObject(3, Objects.requireNonNull(distributionId, "distribution"));
            return update.executeUpdate() == 1;
        }
    }

    private static Distribution distribution(ResultSet rows) throws SQLException {
        return new Distribution(rows.getObject(1, UUID.class), rows.getObject(2, UUID.class),
                rows.getObject(3, UUID.class), rows.getString(4), DistributionState.valueOf(rows.getString(5)),
                rows.getString(6), rows.getObject(7, UUID.class), instant(rows, 8), rows.getObject(9, UUID.class),
                instant(rows, 10), instant(rows, 11), rows.getInt(12));
    }

    private static Instant instant(ResultSet rows, int column) throws SQLException {
        var value = rows.getObject(column, OffsetDateTime.class);
        return value == null ? null : value.toInstant();
    }
}
