package tn.supcom.tupletrace.security;

import tn.supcom.tupletrace.security.oauth.OAuthScopes;
import javax.sql.DataSource;
import java.io.IOException;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.function.Supplier;

/** Services internes pour le périmètre des jetons d'accès de la plateforme. */
public final class AccessTokens {
    public record Identity(UUID subject, UUID tokenId, Instant expiresAt, UUID organization, TotpFactor.Proof proof, String oauthScope) {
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
            return sign(connection, subject, organization, proof, null);
        }
    }

    public String issueOAuth(Connection connection, UUID subject, UUID organization, TotpFactor.Proof proof, String scope)
            throws SQLException, IOException, GeneralSecurityException {
        if (organization == null || (scope != null && !OAuthScopes.canonical(scope))) throw TokenProfile.invalid();
        return sign(connection, subject, organization, proof, scope == null ? "" : scope);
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
        try (var query = connection.prepareStatement(SELECT + USABLE + " AND key_id=?")) {
            query.setObject(1, kid);
            try (var rows = query.executeQuery()) {
                if (!rows.next()) throw TokenProfile.invalid();
            }
        }
        var identity = profile.verify(token, kid, keys.publicKey(kid), clock.instant());
        try (var query = connection.prepareStatement("SELECT 1 FROM tt.revoked_access_token WHERE token_id=? UNION ALL SELECT 1 FROM tt.app_user WHERE id=? AND sessions_revoked_at>=?")) {
            query.setObject(1, identity.tokenId());
            query.setObject(2, identity.subject());
            query.setTimestamp(3, java.sql.Timestamp.from(identity.expiresAt().minus(TokenProfile.LIFETIME)));
            try (var rows = query.executeQuery()) {
                if (rows.next()) throw TokenProfile.invalid();
            }
        }
        return identity;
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
