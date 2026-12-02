package tn.supcom.tupletrace.domain.distribution.jdbc;

import tn.supcom.tupletrace.domain.distribution.NewRecipient;
import tn.supcom.tupletrace.domain.distribution.Recipient;
import tn.supcom.tupletrace.domain.distribution.RecipientStatus;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;

/**
 * Accès PostgreSQL aux profils de destinataires (tt.recipient, V14). Mêmes règles que les dépôts des
 * jeux : connexion et transaction fournies par l'appelant, toute lecture filtrée par l'organisation
 * (un profil d'une autre organisation est introuvable), requêtes paramétrées uniquement.
 */
public final class RecipientRepository {
    public static final int MAX_LIST = 1_000;

    private static final String SELECT = """
            SELECT r.id, r.organization_id, r.user_id, u.email, r.purpose, r.valid_until, r.status, r.created_at
            FROM tt.recipient r
            JOIN tt.app_user u ON u.id = r.user_id AND u.organization_id = r.organization_id
            WHERE r.organization_id = ?""";

    /** Crée le profil ; la base vérifie le compte (rôle DESTINATAIRE, actif) et l'auteur. */
    public void insert(Connection connection, NewRecipient recipient) throws SQLException {
        Objects.requireNonNull(recipient, "destinataire");
        try (var insert = connection.prepareStatement("""
                INSERT INTO tt.recipient (id, organization_id, user_id, purpose, valid_until, created_by)
                VALUES (?, ?, ?, ?, ?, ?)""")) {
            insert.setObject(1, recipient.id());
            insert.setObject(2, recipient.organizationId());
            insert.setObject(3, recipient.userId());
            insert.setString(4, recipient.purpose());
            insert.setObject(5, OffsetDateTime.ofInstant(recipient.validUntil(), ZoneOffset.UTC));
            insert.setObject(6, recipient.createdBy());
            insert.executeUpdate();
        }
    }

    public Optional<Recipient> find(Connection connection, UUID organizationId, UUID recipientId) throws SQLException {
        try (var query = connection.prepareStatement(SELECT + " AND r.id = ?")) {
            query.setObject(1, Objects.requireNonNull(organizationId, "organisation"));
            query.setObject(2, Objects.requireNonNull(recipientId, "destinataire"));
            try (var rows = query.executeQuery()) {
                return rows.next() ? Optional.of(recipient(rows)) : Optional.empty();
            }
        }
    }

    /** Les profils de l'organisation, du plus récent au plus ancien, au plus {@code limit}. */
    public List<Recipient> list(Connection connection, UUID organizationId, int limit) throws SQLException {
        if (limit < 1 || limit > MAX_LIST) {
            throw new IllegalArgumentException("limite hors de [1, " + MAX_LIST + "]");
        }
        try (var query = connection.prepareStatement(SELECT + " ORDER BY r.created_at DESC, r.id LIMIT ?")) {
            query.setObject(1, Objects.requireNonNull(organizationId, "organisation"));
            query.setInt(2, limit);
            try (var rows = query.executeQuery()) {
                var result = new ArrayList<Recipient>();
                while (rows.next()) {
                    result.add(recipient(rows));
                }
                return List.copyOf(result);
            }
        }
    }

    /**
     * Révoque un profil encore ACTIVE de l'organisation (transition définitive, contrôlée aussi par la base).
     *
     * @return {@code false} si le profil n'existe pas dans l'organisation ou n'est plus ACTIVE
     */
    public boolean revoke(Connection connection, UUID organizationId, UUID recipientId) throws SQLException {
        try (var update = connection.prepareStatement(
                "UPDATE tt.recipient SET status = 'REVOKED' WHERE organization_id = ? AND id = ? AND status = 'ACTIVE'")) {
            update.setObject(1, Objects.requireNonNull(organizationId, "organisation"));
            update.setObject(2, Objects.requireNonNull(recipientId, "destinataire"));
            return update.executeUpdate() == 1;
        }
    }

    private static Recipient recipient(ResultSet rows) throws SQLException {
        return new Recipient(rows.getObject(1, UUID.class), rows.getObject(2, UUID.class), rows.getObject(3, UUID.class),
                rows.getString(4), rows.getString(5), rows.getObject(6, OffsetDateTime.class).toInstant(),
                RecipientStatus.valueOf(rows.getString(7)), rows.getObject(8, OffsetDateTime.class).toInstant());
    }
}
