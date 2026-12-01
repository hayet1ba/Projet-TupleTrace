package tn.supcom.tupletrace.domain.dataset.jdbc;

import tn.supcom.tupletrace.domain.dataset.DatasetVersion;
import tn.supcom.tupletrace.domain.dataset.NewDatasetVersion;
import tn.supcom.tupletrace.domain.dataset.Sha256Digest;
import tn.supcom.tupletrace.domain.dataset.VersionKind;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * Accès PostgreSQL aux versions de contenu (tt.dataset_version, V10). Une version n'est jamais
 * modifiée ni supprimée : la table est en ajout seul. Mêmes règles que {@link DatasetRepository} :
 * connexion fournie par l'appelant, lectures filtrées par organisation, requêtes paramétrées.
 */
public final class DatasetVersionRepository {
    private static final Pattern STORAGE_REF = Pattern.compile("^([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\\.ttseg$");
    private static final String COLUMNS = """
            id, organization_id, dataset_id, version_no, schema_version, kind, parent_version_id, row_count,
            content_sha256, storage_ref, key_version, format_version, created_by, created_at""";

    public DatasetVersion insert(Connection connection, NewDatasetVersion version) throws SQLException {
        Objects.requireNonNull(version, "version");
        try (var insert = connection.prepareStatement("""
                INSERT INTO tt.dataset_version (id, organization_id, dataset_id, version_no, schema_version, kind,
                    parent_version_id, row_count, content_sha256, storage_ref, key_version, format_version, created_by)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                RETURNING created_at""")) {
            insert.setObject(1, version.id());
            insert.setObject(2, version.organizationId());
            insert.setObject(3, version.datasetId());
            insert.setInt(4, version.versionNo());
            insert.setInt(5, version.schemaVersion());
            insert.setString(6, version.kind().name());
            insert.setObject(7, version.parentVersionId());
            insert.setLong(8, version.rowCount());
            insert.setBytes(9, version.contentSha256().bytes());
            insert.setString(10, version.storageRef());
            insert.setInt(11, version.keyVersion());
            insert.setShort(12, (short) version.formatVersion());
            insert.setObject(13, version.createdBy());
            try (var rows = insert.executeQuery()) {
                rows.next();
                return new DatasetVersion(version, DatasetRepository.instant(rows, 1));
            }
        }
    }

    public Optional<DatasetVersion> find(Connection connection, UUID organizationId, UUID versionId)
            throws SQLException {
        try (var query = connection.prepareStatement(
                "SELECT " + COLUMNS + " FROM tt.dataset_version WHERE organization_id = ? AND id = ?")) {
            query.setObject(1, Objects.requireNonNull(organizationId, "organisation"));
            query.setObject(2, Objects.requireNonNull(versionId, "version"));
            try (var rows = query.executeQuery()) {
                return rows.next() ? Optional.of(version(rows)) : Optional.empty();
            }
        }
    }

    /** La version la plus récente d'un jeu, ou vide si le jeu n'existe pas dans cette organisation. */
    public Optional<DatasetVersion> latest(Connection connection, UUID organizationId, UUID datasetId)
            throws SQLException {
        try (var query = connection.prepareStatement("SELECT " + COLUMNS
                + " FROM tt.dataset_version WHERE organization_id = ? AND dataset_id = ? ORDER BY version_no DESC LIMIT 1")) {
            query.setObject(1, Objects.requireNonNull(organizationId, "organisation"));
            query.setObject(2, Objects.requireNonNull(datasetId, "jeu"));
            try (var rows = query.executeQuery()) {
                return rows.next() ? Optional.of(version(rows)) : Optional.empty();
            }
        }
    }

    private static DatasetVersion version(ResultSet rows) throws SQLException {
        var storage = STORAGE_REF.matcher(rows.getString(10));
        if (!storage.matches()) {
            throw new SQLException("Nom de fichier de stockage inattendu");
        }
        var content = new NewDatasetVersion(rows.getObject(1, UUID.class), rows.getObject(2, UUID.class),
                rows.getObject(3, UUID.class), rows.getInt(4), rows.getInt(5), VersionKind.valueOf(rows.getString(6)),
                rows.getObject(7, UUID.class), rows.getLong(8), Sha256Digest.of(rows.getBytes(9)),
                UUID.fromString(storage.group(1)), rows.getInt(11), rows.getShort(12), rows.getObject(13, UUID.class));
        return new DatasetVersion(content, DatasetRepository.instant(rows, 14));
    }
}
