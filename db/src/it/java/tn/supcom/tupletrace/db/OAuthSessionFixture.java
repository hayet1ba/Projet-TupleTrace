package tn.supcom.tupletrace.db;

import tn.supcom.tupletrace.security.TotpFactor;

import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.util.UUID;

/** Only for the disposable database. Real code consumption is covered by OAuthPersistenceChecks. */
final class OAuthSessionFixture {
    private OAuthSessionFixture() {}

    static UUID consumed(Connection operator, UUID user, UUID org, String scope, TotpFactor.Proof proof)
            throws SQLException {
        try (var q = operator.prepareStatement("""
                WITH interaction AS (
                    INSERT INTO tt.oauth_interaction(id,browser_hash,client_id,redirect_uri,challenge,
                        state,scope,phase,created_at,expires_at,subject,organization_id,authenticated_at,
                        factor_id,factor_time,used_recovery)
                    SELECT gen_random_uuid(),sha256(uuid_send(gen_random_uuid())),'fixture',
                        'https://example.invalid/callback',repeat('A',43),'fixture',?,'ISSUED',
                        now(),now()+interval '5 minutes',?,?,now(),?,?,?
                    WHERE current_database()='tupletrace_test' RETURNING id
                )
                INSERT INTO tt.oauth_code(interaction_id,code_hash,issued_at,expires_at,consumed_at)
                SELECT id,sha256(uuid_send(gen_random_uuid())),now(),now()+interval '60 seconds',now()
                FROM interaction RETURNING id
                """)) {
            q.setString(1, scope);
            q.setObject(2, user);
            q.setObject(3, org);
            q.setObject(4, proof == null ? null : proof.factor());
            q.setTimestamp(5, proof == null ? null : Timestamp.from(proof.time()));
            q.setBoolean(6, proof != null && proof.recovered());
            try (var rows = q.executeQuery()) {
                if (!rows.next()) throw new SQLException("Expected disposable database");
                return rows.getObject(1, UUID.class);
            }
        }
    }
}
