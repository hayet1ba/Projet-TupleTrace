package tn.supcom.tupletrace.domain.distribution.jdbc;

import tn.supcom.tupletrace.domain.distribution.NewDownloadLink;
import tn.supcom.tupletrace.domain.distribution.RecipientCopy;
import tn.supcom.tupletrace.domain.distribution.StoredCopy;

import java.sql.Connection;
import java.sql.SQLException;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;

/**
 * Copies, liens et téléchargements vus par le destinataire (tt.distribution_copy V14, tt.download_link,
 * tt.copy_download et tt.consume_download V16). Connexion et transaction fournies par l'appelant ;
 * toute lecture est filtrée par l'organisation <b>et</b> par le compte du destinataire : la copie d'un
 * autre compte est introuvable. Requêtes paramétrées uniquement.
 */
public final class CopyRepository {
    public static final int MAX_LIST = 1_000;

    /** Copies servables : distribution VALIDATED, profil du compte ACTIVE et non expiré. */
    private static final String SERVABLE = """
            FROM tt.distribution_copy c
            JOIN tt.recipient p ON p.id = c.recipient_id AND p.organization_id = c.organization_id
            JOIN tt.distribution d ON d.id = c.distribution_id AND d.organization_id = c.organization_id
            WHERE c.organization_id = ? AND p.user_id = ? AND d.state = 'VALIDATED'
              AND p.status = 'ACTIVE' AND p.valid_until > statement_timestamp()""";

    /** Les copies servables du compte, de la plus récente à la plus ancienne, avec le quota restant compté. */
    public List<RecipientCopy> listForRecipient(Connection connection, UUID organizationId, UUID userId, int limit)
            throws SQLException {
        if (limit < 1 || limit > MAX_LIST) {
            throw new IllegalArgumentException("limite hors de [1, " + MAX_LIST + "]");
        }
        try (var query = connection.prepareStatement("""
                SELECT c.id, s.name, c.row_count,
                       greatest(r.quota - (SELECT count(*) FROM tt.copy_download k WHERE k.copy_id = c.id
                               AND k.organization_id = c.organization_id), 0)
                FROM tt.distribution_copy c
                JOIN tt.recipient p ON p.id = c.recipient_id AND p.organization_id = c.organization_id
                JOIN tt.distribution d ON d.id = c.distribution_id AND d.organization_id = c.organization_id
                JOIN tt.dataset s ON s.id = c.dataset_id AND s.organization_id = c.organization_id
                JOIN tt.distribution_recipient r ON r.distribution_id = c.distribution_id
                     AND r.recipient_id = c.recipient_id AND r.organization_id = c.organization_id
                WHERE c.organization_id = ? AND p.user_id = ? AND d.state = 'VALIDATED'
                  AND p.status = 'ACTIVE' AND p.valid_until > statement_timestamp()
                ORDER BY c.created_at DESC, c.id LIMIT ?""")) {
            query.setObject(1, Objects.requireNonNull(organizationId, "organisation"));
            query.setObject(2, Objects.requireNonNull(userId, "compte"));
            query.setInt(3, limit);
            try (var rows = query.executeQuery()) {
                var result = new ArrayList<RecipientCopy>();
                while (rows.next()) {
                    result.add(new RecipientCopy(rows.getObject(1, UUID.class), rows.getString(2), rows.getLong(3),
                            rows.getInt(4)));
                }
                return List.copyOf(result);
            }
        }
    }

    /** La copie servable {@code copyId} du compte, ou vide (autre organisation, autre compte, état, profil). */
    public Optional<StoredCopy> findForRecipient(Connection connection, UUID organizationId, UUID userId, UUID copyId)
            throws SQLException {
        try (var query = connection.prepareStatement("""
                SELECT c.id, c.organization_id, c.distribution_id, c.dataset_id, c.content_sha256, c.storage_ref,
                       c.key_version, c.format_version
                """ + SERVABLE + " AND c.id = ?")) {
            query.setObject(1, Objects.requireNonNull(organizationId, "organisation"));
            query.setObject(2, Objects.requireNonNull(userId, "compte"));
            query.setObject(3, Objects.requireNonNull(copyId, "copie"));
            try (var rows = query.executeQuery()) {
                if (!rows.next()) {
                    return Optional.empty();
                }
                return Optional.of(new StoredCopy(rows.getObject(1, UUID.class), rows.getObject(2, UUID.class),
                        rows.getObject(3, UUID.class), rows.getObject(4, UUID.class), rows.getBytes(5),
                        rows.getString(6), rows.getInt(7), rows.getInt(8)));
            }
        }
    }

    /** La copie existe-t-elle dans l'organisation (cible d'un audit de refus) ? */
    public boolean existsInOrganization(Connection connection, UUID organizationId, UUID copyId) throws SQLException {
        try (var query = connection.prepareStatement(
                "SELECT 1 FROM tt.distribution_copy WHERE organization_id = ? AND id = ?")) {
            query.setObject(1, Objects.requireNonNull(organizationId, "organisation"));
            query.setObject(2, Objects.requireNonNull(copyId, "copie"));
            try (var rows = query.executeQuery()) {
                return rows.next();
            }
        }
    }

    /**
     * Crée le lien ; la base vérifie l'état, le destinataire, l'auteur et le quota réservé (V16), et
     * calcule l'expiration à partir de son horloge.
     *
     * @return l'expiration du lien
     */
    public Instant insertLink(Connection connection, NewDownloadLink link) throws SQLException {
        Objects.requireNonNull(link, "lien");
        try (var insert = connection.prepareStatement("""
                INSERT INTO tt.download_link (id, organization_id, distribution_id, copy_id, created_by, token_sha256,
                                              max_uses, expires_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, statement_timestamp() + make_interval(mins => ?))
                RETURNING expires_at""")) {
            insert.setObject(1, link.id());
            insert.setObject(2, link.organizationId());
            insert.setObject(3, link.distributionId());
            insert.setObject(4, link.copyId());
            insert.setObject(5, link.createdBy());
            insert.setBytes(6, link.tokenSha256());
            insert.setInt(7, link.maxUses());
            insert.setInt(8, link.ttlMinutes());
            try (var rows = insert.executeQuery()) {
                rows.next();
                return rows.getObject(1, OffsetDateTime.class).toInstant();
            }
        }
    }

    /**
     * Pré-contrôle en lecture seule : un lien non expiré de cette copie porte-t-il ce jeton ? Il évite de
     * déchiffrer pour un jeton faux ; la décision reste celle de {@link #consume}, sous verrou.
     */
    public boolean linkLooksUsable(Connection connection, UUID organizationId, UUID copyId, byte[] tokenSha256)
            throws SQLException {
        try (var query = connection.prepareStatement("""
                SELECT 1 FROM tt.download_link
                WHERE organization_id = ? AND copy_id = ? AND token_sha256 = ? AND expires_at > statement_timestamp()""")) {
            query.setObject(1, Objects.requireNonNull(organizationId, "organisation"));
            query.setObject(2, Objects.requireNonNull(copyId, "copie"));
            query.setBytes(3, Objects.requireNonNull(tokenSha256, "jeton"));
            try (var rows = query.executeQuery()) {
                return rows.next();
            }
        }
    }

    /**
     * Consomme un usage dans la transaction appelante (tt.consume_download).
     *
     * @return l'identifiant du téléchargement, ou vide pour tout refus (sans motif)
     */
    public Optional<UUID> consume(Connection connection, UUID organizationId, UUID actor, UUID copyId,
                                  byte[] tokenSha256, UUID correlation) throws SQLException {
        try (var call = connection.prepareStatement("SELECT tt.consume_download(?, ?, ?, ?, ?)")) {
            call.setObject(1, Objects.requireNonNull(organizationId, "organisation"));
            call.setObject(2, Objects.requireNonNull(actor, "compte"));
            call.setObject(3, Objects.requireNonNull(copyId, "copie"));
            call.setBytes(4, Objects.requireNonNull(tokenSha256, "jeton"));
            call.setObject(5, Objects.requireNonNull(correlation, "corrélation"));
            try (var rows = call.executeQuery()) {
                rows.next();
                return Optional.ofNullable(rows.getObject(1, UUID.class));
            }
        }
    }
}
