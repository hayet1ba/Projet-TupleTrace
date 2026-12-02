package tn.supcom.tupletrace.api.distribution;

import tn.supcom.tupletrace.api.AuditTrail;
import tn.supcom.tupletrace.domain.distribution.NewDownloadLink;
import tn.supcom.tupletrace.domain.distribution.RecipientCopy;
import tn.supcom.tupletrace.domain.distribution.StoredCopy;
import tn.supcom.tupletrace.domain.distribution.jdbc.CopyRepository;
import tn.supcom.tupletrace.security.AccessTokens;

import java.sql.Connection;
import java.sql.SQLException;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

/** Accès aux copies, liens et téléchargements, et à l'audit, sur la connexion de la transaction. */
interface CopyStore {
    List<RecipientCopy> copies(Connection db, UUID organization, UUID user) throws SQLException;

    Optional<StoredCopy> copy(Connection db, UUID organization, UUID user, UUID copy) throws SQLException;

    boolean exists(Connection db, UUID organization, UUID copy) throws SQLException;

    Instant insertLink(Connection db, NewDownloadLink link) throws SQLException;

    boolean linkLooksUsable(Connection db, UUID organization, UUID copy, byte[] tokenSha256) throws SQLException;

    Optional<UUID> consume(Connection db, UUID organization, UUID actor, UUID copy, byte[] tokenSha256,
                           UUID correlation) throws SQLException;

    void audit(Connection db, AccessTokens.Identity who, AuditTrail.Event event, UUID target, UUID correlation)
            throws SQLException;

    static CopyStore jdbc() {
        var copies = new CopyRepository();
        return new CopyStore() {
            @Override
            public List<RecipientCopy> copies(Connection db, UUID organization, UUID user) throws SQLException {
                return copies.listForRecipient(db, organization, user, CopyRepository.MAX_LIST);
            }

            @Override
            public Optional<StoredCopy> copy(Connection db, UUID organization, UUID user, UUID copy) throws SQLException {
                return copies.findForRecipient(db, organization, user, copy);
            }

            @Override
            public boolean exists(Connection db, UUID organization, UUID copy) throws SQLException {
                return copies.existsInOrganization(db, organization, copy);
            }

            @Override
            public Instant insertLink(Connection db, NewDownloadLink link) throws SQLException {
                return copies.insertLink(db, link);
            }

            @Override
            public boolean linkLooksUsable(Connection db, UUID organization, UUID copy, byte[] tokenSha256)
                    throws SQLException {
                return copies.linkLooksUsable(db, organization, copy, tokenSha256);
            }

            @Override
            public Optional<UUID> consume(Connection db, UUID organization, UUID actor, UUID copy, byte[] tokenSha256,
                                          UUID correlation) throws SQLException {
                return copies.consume(db, organization, actor, copy, tokenSha256, correlation);
            }

            @Override
            public void audit(Connection db, AccessTokens.Identity who, AuditTrail.Event event, UUID target,
                              UUID correlation) throws SQLException {
                AuditTrail.append(db, who, event, target, correlation);
            }
        };
    }
}
