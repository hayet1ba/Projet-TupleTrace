package tn.supcom.tupletrace.security.oauth;

import tn.supcom.tupletrace.security.VerifiedAccount;
import tn.supcom.tupletrace.security.TotpFactor;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;

/**
 * Server-side persistence. The caller owns the active transaction and its connection,
 * rolls back storage failures, and releases codes/grants to other parties only after commit.
 * Build the registry from trusted deployment configuration.
 */
public final class OAuthStore {
    private final PublicClientRegistry clients;

    public OAuthStore(PublicClientRegistry clients) {
        this.clients = Objects.requireNonNull(clients);
    }

    public record Interaction(UUID id, OAuthSecret binding) {}
    public record View(String clientId, String redirectUri, String state, String scope, String phase) {
        @Override public String toString() { return "View[redacted]"; }
    }
    public record Grant(UUID codeId, UUID subject, UUID organization, String scope,
                        Instant authenticatedAt, TotpFactor.Proof proof) {
        @Override public String toString() { return "Grant[redacted]"; }
    }
    /** Available only after all client, callback and PKCE bindings match. */
    public static final class ReusedCode extends RuntimeException {
        private final UUID codeId;
        private ReusedCode(UUID codeId) {
            super("invalid_grant");
            this.codeId = codeId;
        }
        public UUID codeId() { return codeId; }
    }

    public Interaction begin(Connection db, Map<String,List<String>> parameters) throws SQLException {
        var request = OAuthRequests.authorize(clients, parameters);
        var handle = new Interaction(UUID.randomUUID(), OAuthSecret.generate());
        try (var q = query(db, "SELECT tt.oauth_begin(?,?,?,?,?,?,?)", handle.id(), handle.binding().digest(),
                request.clientId(), request.redirectUri(), request.challenge(), request.state(), request.scope())) {
            q.execute();
        }
        return handle;
    }

    public View view(Connection db, Interaction handle) throws SQLException {
        try (var q = query(db, "SELECT * FROM tt.oauth_view(?,?)", handle.id(), handle.binding().digest());
             var rows = q.executeQuery()) {
            if (!rows.next()) throw OAuthError.ACCESS_DENIED.failure();
            return new View(rows.getString("client_id"), rows.getString("redirect_uri"), rows.getString("state"),
                    rows.getString("scope"), rows.getString("phase"));
        }
    }

    /** Attach fresh IAM evidence. The public API has no overload taking browser-supplied actor or factor IDs. */
    public void authenticate(Connection db, Interaction handle, VerifiedAccount account) throws SQLException {
        if (account == null) throw OAuthError.ACCESS_DENIED.failure();
        var proof = account.proof();
        requireDecision(db, "SELECT tt.oauth_authenticate(?,?,?,?,?,?::timestamptz)", handle.id(),
                handle.binding().digest(), account.subject(), account.organization(), proof == null ? null : proof.factor(),
                proof == null ? null : Timestamp.from(proof.time()));
        if (proof != null && proof.recovered()) requireDecision(db,"SELECT tt.iam_mark_recovery(?,?)",
                handle.id(),handle.binding().digest());
    }

    public void deny(Connection db, Interaction handle) throws SQLException {
        requireDecision(db, "SELECT tt.oauth_deny(?,?)", handle.id(), handle.binding().digest());
    }

    /** The trusted caller has verified browser consent and CSRF before calling. */
    public OAuthSecret approve(Connection db, Interaction handle) throws SQLException {
        var code = OAuthSecret.generate();
        requireDecision(db, "SELECT tt.oauth_issue(?,?,?)", handle.id(), handle.binding().digest(), code.digest());
        return code;
    }

    public Grant consume(Connection db, Map<String,List<String>> parameters) throws SQLException {
        var request = OAuthRequests.exchange(clients, parameters);
        var digest = OAuthSecret.parse(request.code()).digest();
        var derived = Pkce.challenge(request.verifier());
        try (var q = query(db, "SELECT * FROM tt.oauth_exchange(?,?,?,?,?)", digest, request.clientId(),
                request.redirectUri(), derived, false)) {
            try (var rows = q.executeQuery()) {
                valid(rows);
                if (!Pkce.matches(request.verifier(), rows.getString("challenge")))
                    throw OAuthError.INVALID_GRANT.failure();
            }
            q.setBoolean(5, true);
            try (var rows = q.executeQuery()) {
                valid(rows);
                var factor = rows.getObject("factor_id", UUID.class);
                return new Grant(rows.getObject("code_id", UUID.class), rows.getObject("subject", UUID.class),
                        rows.getObject("organization_id", UUID.class), rows.getString("scope"),
                        rows.getTimestamp("authenticated_at").toInstant(),
                        factor == null ? null : new TotpFactor.Proof(factor, rows.getTimestamp("factor_time").toInstant()));
            }
        }
    }

    private static void valid(ResultSet rows) throws SQLException {
        if (!rows.next()) throw new SQLException("Missing OAuth exchange result");
        switch (rows.getString("outcome")) {
            case "VALID" -> { }
            case "REUSED" -> throw new ReusedCode(rows.getObject("code_id", UUID.class));
            default -> throw OAuthError.INVALID_GRANT.failure();
        }
    }

    private static void requireDecision(Connection db, String sql, Object... args) throws SQLException {
        try (var q = query(db, sql, args); var rows = q.executeQuery()) {
            if (!rows.next() || !rows.getBoolean(1)) throw OAuthError.ACCESS_DENIED.failure();
        }
    }

    private static PreparedStatement query(Connection db, String sql, Object... args) throws SQLException {
        if (db.getAutoCommit()) throw new SQLException("OAuth persistence requires an active transaction");
        var q = db.prepareStatement(sql);
        try {
            for (int i = 0; i < args.length; i++) q.setObject(i + 1, args[i]);
            return q;
        } catch (SQLException failure) {
            q.close();
            throw failure;
        }
    }
}
