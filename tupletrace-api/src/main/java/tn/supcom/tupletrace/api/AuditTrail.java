package tn.supcom.tupletrace.api;

import tn.supcom.tupletrace.security.AccessTokens;

import java.sql.Connection;
import java.sql.SQLException;
import java.util.Objects;
import java.util.UUID;

/** Structured writes to the PostgreSQL audit chain. */
public final class AuditTrail {
    private AuditTrail() {}

    /** Names are persisted verbatim and participate in the event hash. */
    public enum Event {
        OAUTH_TOKEN_ISSUED,
        IAM_LOGOUT, IAM_FACTOR_REVOKED, IAM_AUTHORIZATION_DENIED, IAM_ORGANIZATION_NOT_FOUND,
        ISSUANCE_SUCCEEDED, ISSUANCE_FAILED, DOWNLOAD_SUCCEEDED, DOWNLOAD_FAILED,
        VERIFICATION_SUCCEEDED, VERIFICATION_FAILED, ACCESS_DENIED
    }

    /**
     * Supply the identity validated by server authentication and the operation's correlation UUID.
     * The target may be null. Authorization is the caller's responsibility.
     * Use the mutation's enlisted connection for mandatory success events. The caller owns
     * the connection and transaction and must roll back on SQLException.
     */
    public static void append(Connection connection, AccessTokens.Identity identity, Event event, UUID target, UUID correlation)
            throws SQLException {
        Objects.requireNonNull(connection, "connection");
        Objects.requireNonNull(identity, "identity");
        Objects.requireNonNull(identity.organization(), "organization");
        Objects.requireNonNull(identity.subject(), "subject");
        Objects.requireNonNull(event, "event");
        Objects.requireNonNull(correlation, "correlation");
        try (var statement = connection.prepareStatement("SELECT tt.append_audit_event(?,?,?,?,?)")) {
            statement.setObject(1, identity.organization());
            statement.setObject(2, identity.subject());
            statement.setString(3, event.name());
            statement.setObject(4, correlation);
            statement.setObject(5, target);
            statement.execute();
        }
    }
}
