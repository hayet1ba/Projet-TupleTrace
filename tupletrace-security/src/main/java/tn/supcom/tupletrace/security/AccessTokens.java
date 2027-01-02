package tn.supcom.tupletrace.security;

import tn.supcom.tupletrace.security.oauth.OAuthScopes;
import javax.sql.DataSource;
import java.io.IOException;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.function.Supplier;

/** Services internes pour le périmètre des jetons d'accès de la plateforme. */
public final class AccessTokens {
    public record Identity(UUID subject, UUID tokenId, Instant expiresAt, UUID organization, TotpFactor.Proof proof,
                           String oauthScope, UUID signingKeyId) {
        public Identity(UUID subject, UUID tokenId, Instant expiresAt, UUID organization,
                        TotpFactor.Proof proof, String oauthScope) {
            this(subject, tokenId, expiresAt, organization, proof, oauthScope, null);
        }

        public Identity(UUID subject, UUID tokenId, Instant expiresAt, UUID organization, TotpFactor.Proof proof) {
            this(subject, tokenId, expiresAt, organization, proof, null);
        }

        /** Uses the MFA time carried by the verified token, together with the live membership check of the caller. */
        public boolean hasRecentTotp(Instant now) {
            return proof != null && proof.factor() != null && proof.time() != null && !proof.recovered()
                    && !proof.time().isAfter(now) && !proof.time().isBefore(now.minusSeconds(300));
        }
    }

    private static final String SELECT = """
            SELECT key_id FROM tt.signing_key_version
            WHERE purpose='ACCESS_TOKEN' AND organization_id IS NULL
              AND store_alias = 'paseto-' || key_id::text AND
            """;
    private static final String USABLE =
            "(status='ACTIVE' OR (status='VERIFY_ONLY' AND verify_until > statement_timestamp()))";
    private final DataSource database;
    private final AccessKeyStore keys;
    private final TokenProfile profile;
    private final Clock clock;

    public AccessTokens(DataSource database, Path directory, Supplier<char[]> password,
                        String issuer, String audience, Clock clock) {
        this.database = database;
        keys = new AccessKeyStore(directory, password);
        profile = new TokenProfile(issuer, audience);
        this.clock = clock;
    }

    public String issue(UUID subject) throws SQLException, IOException, GeneralSecurityException {
        return issue(subject, null);
    }

    public String issue(UUID subject, UUID organization) throws SQLException, IOException, GeneralSecurityException {
        return issue(subject, organization, null);
    }

    public String issue(UUID subject, UUID organization, TotpFactor.Proof proof) throws SQLException, IOException, GeneralSecurityException {
        try (var connection = database.getConnection()) {
            String value = sign(connection, subject, organization, proof, null);
            // As for OAuth, never deliver a token that the published certificate cannot verify.
            try {
                verifySignature(connection, value, TokenProfile.keyId(value));
            } catch (IllegalArgumentException invalid) {
                throw new GeneralSecurityException("Access signing key verification failed", invalid);
            }
            return value;
        }
    }

    public record Issued(String value, Identity identity) {
        @Override public String toString() { return "Issued[redacted]"; }
    }

    /** The caller must commit code consumption, attachment and audit together before delivery. */
    public Issued issueOAuth(Connection connection, UUID codeId, UUID subject, UUID organization,
                             TotpFactor.Proof proof, String scope)
            throws SQLException, IOException, GeneralSecurityException {
        if (connection.getAutoCommit()) throw new SQLException("OAuth issuance requires an active transaction");
        if (organization == null || (scope != null && !OAuthScopes.canonical(scope))) throw TokenProfile.invalid();
        String value = sign(connection, subject, organization, proof, scope == null ? "" : scope);
        var identity = verifySignature(connection, value, TokenProfile.keyId(value));
        try (var attach = connection.prepareStatement("SELECT tt.oauth_attach(?,?,?::timestamptz)")) {
            attach.setObject(1, codeId);
            attach.setObject(2, identity.tokenId());
            attach.setTimestamp(3, Timestamp.from(identity.expiresAt()));
            try (var rows = attach.executeQuery()) {
                if (!rows.next() || !rows.getBoolean(1)) throw new SQLException("OAuth token association failed");
            }
        }
        requireCurrent(connection, identity);
        return new Issued(value, identity);
    }

    private String sign(Connection connection, UUID subject, UUID organization, TotpFactor.Proof proof, String scope)
            throws SQLException, IOException, GeneralSecurityException {
        Instant now = clock.instant();
        try (var query = connection.prepareStatement(SELECT + "status='ACTIVE'"); var rows = query.executeQuery()) {
            if (!rows.next()) throw new IllegalStateException("No active access key");
            UUID kid = rows.getObject(1, UUID.class);
            return profile.issue(subject, organization, now, kid, keys.signingKey(kid), proof, scope);
        }
    }

    public Identity verify(String token) throws SQLException, IOException, GeneralSecurityException {
        UUID kid = TokenProfile.keyId(token);
        try (var connection = database.getConnection()) {
            return verify(connection, token, kid);
        }
    }

    /** The caller owns the connection, including any ambient JTA transaction. */
    public Identity verify(Connection connection, String token) throws SQLException, IOException, GeneralSecurityException {
        return verify(connection, token, TokenProfile.keyId(token));
    }

    private Identity verify(Connection connection, String token, UUID kid) throws SQLException, IOException, GeneralSecurityException {
        var identity = verifySignature(connection, token, kid);
        requireCurrent(connection, identity);
        return identity;
    }

    private Identity verifySignature(Connection connection, String token, UUID kid) throws SQLException, IOException, GeneralSecurityException {
        try (var query = connection.prepareStatement(SELECT + USABLE + " AND key_id=?")) {
            query.setObject(1, kid);
            try (var rows = query.executeQuery()) {
                if (!rows.next()) throw TokenProfile.invalid();
            }
        }
        return profile.verify(token, kid, keys.publicKey(kid), clock.instant());
    }

    private static void requireCurrent(Connection connection, Identity identity) throws SQLException {
        if (!isCurrent(connection, identity)) throw TokenProfile.invalid();
    }

    /** Recheck persistence for a previously verified identity. Does not authenticate a bearer. */
    public static boolean isCurrent(Connection connection, Identity identity) throws SQLException {
        if (identity.signingKeyId() == null) return false;
        var proof = identity.proof();
        String sql = "SELECT tt.iam_token_current(?,?,?,?::timestamptz,?,?,?::timestamptz,?)"
                + " AND EXISTS (" + SELECT + USABLE + " AND key_id=?)";
        try (var query = connection.prepareStatement(sql)) {
            query.setObject(1, identity.tokenId());
            query.setObject(2, identity.subject());
            query.setObject(3, identity.organization());
            query.setTimestamp(4, Timestamp.from(identity.expiresAt()));
            query.setString(5, identity.oauthScope());
            query.setObject(6, proof == null ? null : proof.factor());
            query.setTimestamp(7, proof == null ? null : Timestamp.from(proof.time()));
            query.setBoolean(8, proof != null && proof.recovered());
            query.setObject(9, identity.signingKeyId());
            try (var rows = query.executeQuery()) {
                return rows.next() && rows.getBoolean(1);
            }
        }
    }

    public Map<String, List<Map<String, String>>> jwks() throws SQLException, IOException, GeneralSecurityException {
        var ids = new ArrayList<UUID>();
        try (var connection = database.getConnection();
             var query = connection.prepareStatement(SELECT + USABLE + " ORDER BY version"); var rows = query.executeQuery()) {
            while (rows.next()) {
                ids.add(rows.getObject(1, UUID.class));
            }
        }
        return jwks(ids);
    }

    /** Formats public certificates for the ordered, eligible platform key identifiers. */
    public Map<String, List<Map<String, String>>> jwks(List<UUID> ids) throws IOException, GeneralSecurityException {
        var publicKeys = new ArrayList<Map<String, String>>();
        for (UUID kid : ids) {
            publicKeys.add(Map.of("kid", kid.toString(), "kty", "OKP", "crv", "Ed25519",
                    "x", AccessKeyStore.coordinate(keys.publicKey(kid))));
        }
        return Map.of("keys", List.copyOf(publicKeys));
    }
}
