package tn.supcom.tupletrace.domain.dataset.jdbc;

import tn.supcom.tupletrace.domain.dataset.AttributeRole;
import tn.supcom.tupletrace.domain.dataset.DataType;
import tn.supcom.tupletrace.domain.dataset.Dataset;
import tn.supcom.tupletrace.domain.dataset.DatasetAttribute;
import tn.supcom.tupletrace.domain.dataset.DatasetSchemaDefinition;
import tn.supcom.tupletrace.domain.dataset.DatasetStatus;
import tn.supcom.tupletrace.domain.dataset.DatasetSummary;
import tn.supcom.tupletrace.domain.dataset.NewDataset;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Types;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;

/**
 * Accès PostgreSQL aux jeux, à leurs schémas et à leurs attributs (tables V10).
 *
 * <p>Règles communes à toutes les méthodes :
 * <ul>
 *   <li>l'appelant fournit la connexion et possède la transaction : il peut ainsi écrire le jeu et
 *       l'événement d'audit sur la même connexion, puis valider ou annuler l'ensemble ;</li>
 *   <li>toute lecture est filtrée par l'organisation : un jeu d'une autre organisation est
 *       introuvable (anti-IDOR, SR-AUZ-02), exactement comme un jeu inexistant ;</li>
 *   <li>requêtes paramétrées uniquement, jamais de concaténation de valeurs dans le SQL.</li>
 * </ul>
 */
public final class DatasetRepository {
    public static final int MAX_LIST = 1_000;

    private static final String DATASET_COLUMNS = "d.id, d.organization_id, d.name, d.status, d.created_by, d.created_at";

    /** Crée un jeu au statut IMPORTED. */
    public Dataset insert(Connection connection, NewDataset dataset) throws SQLException {
        Objects.requireNonNull(dataset, "jeu");
        try (var insert = connection.prepareStatement("""
                INSERT INTO tt.dataset (id, organization_id, name, created_by) VALUES (?, ?, ?, ?)
                RETURNING status, created_at""")) {
            insert.setObject(1, dataset.id());
            insert.setObject(2, dataset.organizationId());
            insert.setString(3, dataset.name());
            insert.setObject(4, dataset.createdBy());
            try (var rows = insert.executeQuery()) {
                rows.next();
                return new Dataset(dataset.id(), dataset.organizationId(), dataset.name(),
                        DatasetStatus.valueOf(rows.getString(1)), dataset.createdBy(), instant(rows, 2));
            }
        }
    }

    /** Enregistre une version de schéma et toutes ses colonnes. */
    public void insertSchema(Connection connection, UUID organizationId, UUID datasetId,
                             DatasetSchemaDefinition schema) throws SQLException {
        Objects.requireNonNull(organizationId, "organisation");
        Objects.requireNonNull(datasetId, "jeu");
        Objects.requireNonNull(schema, "schéma");
        try (var insert = connection.prepareStatement(
                "INSERT INTO tt.dataset_schema (organization_id, dataset_id, schema_version) VALUES (?, ?, ?)")) {
            insert.setObject(1, organizationId);
            insert.setObject(2, datasetId);
            insert.setInt(3, schema.schemaVersion());
            insert.executeUpdate();
        }
        try (var insert = connection.prepareStatement("""
                INSERT INTO tt.dataset_attribute (organization_id, dataset_id, schema_version, attribute_id, name,
                    data_type, decimal_precision, decimal_scale, role, tolerance, step)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""")) {
            for (var attribute : schema.attributes()) {
                insert.setObject(1, organizationId);
                insert.setObject(2, datasetId);
                insert.setInt(3, schema.schemaVersion());
                insert.setInt(4, attribute.attributeId());
                insert.setString(5, attribute.name());
                insert.setString(6, attribute.type().name());
                setNullableInt(insert, 7, attribute.precision());
                setNullableInt(insert, 8, attribute.scale());
                insert.setString(9, attribute.role().name());
                insert.setBigDecimal(10, attribute.tolerance());
                insert.setBigDecimal(11, attribute.step());
                insert.addBatch();
            }
            insert.executeBatch();
        }
    }

    public Optional<Dataset> find(Connection connection, UUID organizationId, UUID datasetId) throws SQLException {
        try (var query = connection.prepareStatement(
                "SELECT " + DATASET_COLUMNS + " FROM tt.dataset d WHERE d.organization_id = ? AND d.id = ?")) {
            query.setObject(1, Objects.requireNonNull(organizationId, "organisation"));
            query.setObject(2, Objects.requireNonNull(datasetId, "jeu"));
            try (var rows = query.executeQuery()) {
                return rows.next() ? Optional.of(dataset(rows)) : Optional.empty();
            }
        }
    }

    /** Un jeu avec sa dernière version, ou vide s'il n'existe pas dans cette organisation. */
    public Optional<DatasetSummary> findSummary(Connection connection, UUID organizationId, UUID datasetId)
            throws SQLException {
        try (var query = connection.prepareStatement(summaries("AND d.id = ?") + " LIMIT 1")) {
            query.setObject(1, Objects.requireNonNull(organizationId, "organisation"));
            query.setObject(2, Objects.requireNonNull(datasetId, "jeu"));
            try (var rows = query.executeQuery()) {
                return rows.next() ? Optional.of(summary(rows)) : Optional.empty();
            }
        }
    }

    /** Les jeux d'une organisation, du plus récent au plus ancien, au plus {@code limit}. */
    public List<DatasetSummary> listSummaries(Connection connection, UUID organizationId, int limit)
            throws SQLException {
        if (limit < 1 || limit > MAX_LIST) {
            throw new IllegalArgumentException("limite hors de [1, " + MAX_LIST + "]");
        }
        try (var query = connection.prepareStatement(summaries("") + " LIMIT ?")) {
            query.setObject(1, Objects.requireNonNull(organizationId, "organisation"));
            query.setInt(2, limit);
            try (var rows = query.executeQuery()) {
                var result = new ArrayList<DatasetSummary>();
                while (rows.next()) {
                    result.add(summary(rows));
                }
                return List.copyOf(result);
            }
        }
    }

    /**
     * Change le statut seulement s'il vaut encore {@code from} : deux traitements concurrents ne
     * peuvent pas tous deux réussir la même transition.
     *
     * @return {@code true} si la ligne a changé
     */
    public boolean changeStatus(Connection connection, UUID organizationId, UUID datasetId,
                                DatasetStatus from, DatasetStatus to) throws SQLException {
        if (!from.canBecome(to)) {
            throw new IllegalArgumentException("transition " + from + " -> " + to + " interdite");
        }
        try (var update = connection.prepareStatement(
                "UPDATE tt.dataset SET status = ? WHERE organization_id = ? AND id = ? AND status = ?")) {
            update.setString(1, to.name());
            update.setObject(2, Objects.requireNonNull(organizationId, "organisation"));
            update.setObject(3, Objects.requireNonNull(datasetId, "jeu"));
            update.setString(4, from.name());
            return update.executeUpdate() == 1;
        }
    }

    /** Le schéma demandé, ou vide s'il n'existe pas dans cette organisation. */
    public Optional<DatasetSchemaDefinition> findSchema(Connection connection, UUID organizationId, UUID datasetId,
                                                       int schemaVersion) throws SQLException {
        try (var query = connection.prepareStatement("""
                SELECT attribute_id, name, data_type, decimal_precision, decimal_scale, role, tolerance, step
                FROM tt.dataset_attribute
                WHERE organization_id = ? AND dataset_id = ? AND schema_version = ?
                ORDER BY attribute_id""")) {
            query.setObject(1, Objects.requireNonNull(organizationId, "organisation"));
            query.setObject(2, Objects.requireNonNull(datasetId, "jeu"));
            query.setInt(3, schemaVersion);
            try (var rows = query.executeQuery()) {
                var attributes = new ArrayList<DatasetAttribute>();
                while (rows.next()) {
                    attributes.add(new DatasetAttribute(rows.getInt(1), rows.getString(2),
                            DataType.valueOf(rows.getString(3)), nullableInt(rows, 4), nullableInt(rows, 5),
                            AttributeRole.valueOf(rows.getString(6)), rows.getBigDecimal(7), rows.getBigDecimal(8)));
                }
                return attributes.isEmpty() ? Optional.empty()
                        : Optional.of(new DatasetSchemaDefinition(schemaVersion, attributes));
            }
        }
    }

    /** Requête commune : chaque jeu avec sa version la plus récente (les jeux sans version sont ignorés). */
    private static String summaries(String extraCondition) {
        return "SELECT " + DATASET_COLUMNS + ", v.version_no, v.row_count FROM tt.dataset d "
                + "JOIN LATERAL (SELECT version_no, row_count FROM tt.dataset_version x "
                + "WHERE x.organization_id = d.organization_id AND x.dataset_id = d.id "
                + "ORDER BY x.version_no DESC LIMIT 1) v ON true "
                + "WHERE d.organization_id = ? " + extraCondition + " ORDER BY d.created_at DESC, d.id";
    }

    private static Dataset dataset(ResultSet rows) throws SQLException {
        return new Dataset(rows.getObject(1, UUID.class), rows.getObject(2, UUID.class), rows.getString(3),
                DatasetStatus.valueOf(rows.getString(4)), rows.getObject(5, UUID.class), instant(rows, 6));
    }

    private static DatasetSummary summary(ResultSet rows) throws SQLException {
        return new DatasetSummary(dataset(rows), rows.getInt(7), rows.getLong(8));
    }

    static java.time.Instant instant(ResultSet rows, int column) throws SQLException {
        return rows.getObject(column, OffsetDateTime.class).toInstant();
    }

    private static void setNullableInt(java.sql.PreparedStatement statement, int index, Integer value)
            throws SQLException {
        if (value == null) {
            statement.setNull(index, Types.SMALLINT);
        } else {
            statement.setInt(index, value);
        }
    }

    private static Integer nullableInt(ResultSet rows, int column) throws SQLException {
        int value = rows.getInt(column);
        return rows.wasNull() ? null : value;
    }
}
