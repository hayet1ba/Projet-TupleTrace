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
        DATASET_IMPORTED, DATASET_IMPORT_REJECTED, DATASET_PROTECTED, DATASET_PROTECTION_REFUSED, OAUTH_TOKEN_ISSUED,
        IAM_LOGOUT, IAM_FACTOR_REVOKED, IAM_AUTHORIZATION_DENIED, IAM_ORGANIZATION_NOT_FOUND,
        ISSUANCE_SUCCEEDED, ISSUANCE_FAILED, DOWNLOAD_SUCCEEDED, DOWNLOAD_FAILED,
        VERIFICATION_SUCCEEDED, VERIFICATION_FAILED, ACCESS_DENIED,
        DISTRIBUTION_PREPARED, DISTRIBUTION_VALIDATED, DISTRIBUTION_FAILED, DISTRIBUTION_REVOKED,
        RECIPIENT_REGISTERED, RECIPIENT_REVOKED, DOWNLOAD_LINK_CREATED,
        COPY_DOWNLOADED, COPY_DOWNLOAD_REFUSED, REGISTRY_CORRECTION,
        INVESTIGATION_COMPLETED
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
        write(connection, identity.organization(), identity.subject(), event.name(), target, correlation);
    }

    enum ProtocolEvent { IAM_CREDENTIAL_REFUSED, IAM_ADMIN_REFUSED, IAM_RECOVERY_REFUSED, IAM_ACCESS_REFUSED, AUTHENTICATION_SUCCEEDED, MFA_REFUSED, AUTHENTICATION_REFUSED, MFA_REQUIRED,
        OAUTH_AUTHORIZATION_GRANTED, OAUTH_AUTHORIZATION_DENIED, OAUTH_CODE_REUSED, OAUTH_EXCHANGE_REFUSED }

    static void write(Connection connection, UUID organization, UUID actor, ProtocolEvent event,
                      UUID target, UUID correlation) throws SQLException {
        write(connection, organization, actor, event.name(), target, correlation);
    }

    private static void write(Connection connection, UUID organization, UUID actor, String kind,
                              UUID target, UUID correlation) throws SQLException {
        try (var statement = connection.prepareStatement("SELECT tt.append_audit_event(?,?,?,?,?)")) {
            statement.setObject(1, organization);
            statement.setObject(2, actor);
            statement.setString(3, kind);
            statement.setObject(4, correlation);
            statement.setObject(5, target);
            statement.execute();
        }
    }
}
