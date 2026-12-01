package tn.supcom.tupletrace.api;

import jakarta.annotation.Resource;
import jakarta.enterprise.context.RequestScoped;
import jakarta.inject.Inject;
import jakarta.transaction.Status;
import jakarta.transaction.UserTransaction;
import tn.supcom.tupletrace.security.AccessTokens;
import tn.supcom.tupletrace.security.oauth.OAuthStore;

import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/** Called from the servlet outside an ambient transaction. The response is built after commit. */
@RequestScoped
public class OAuthTransactions {
    @Resource UserTransaction transaction;
    @Resource(lookup = "java:/jdbc/TupleTraceDS") DataSource database;
    @Inject AccessTokens tokens;
    @Inject AccountDirectory directory;

    @FunctionalInterface interface Work<T> { T run(Connection connection) throws Exception; }

    <T> T run(Work<T> work) throws Exception {
        transaction.begin();
        try {
            T result;
            try (var db = database.getConnection()) {
                result = work.run(db);
            }
            transaction.commit();
            return result;
        } finally {
            int status = transaction.getStatus();
            if (status == Status.STATUS_ACTIVE || status == Status.STATUS_MARKED_ROLLBACK) transaction.rollback();
        }
    }

    record Token(String value, long seconds, String scope) {
        @Override public String toString() { return "Token[redacted]"; }
    }

    Token exchange(OAuthStore store, Map<String,List<String>> parameters, UUID correlation) throws Exception {
        return run(db -> {
            OAuthStore.Grant grant;
            try {
                grant = store.consume(db, parameters);
            } catch (OAuthStore.ReusedCode replay) {
                try (var revoke = db.prepareStatement("SELECT tt.oauth_revoke_replay(?)")) {
                    revoke.setObject(1, replay.codeId());
                    revoke.execute();
                }
                AuditTrail.write(db, null, null, AuditTrail.ProtocolEvent.OAUTH_CODE_REUSED, replay.codeId(), correlation);
                return null; // Commit the revocation before sending invalid_grant.
            }
            var proof=grant.proof();
            try(var q=db.prepareStatement("SELECT * FROM tt.iam_code_evidence(?)")) {
                q.setObject(1,grant.codeId());
                try(var r=q.executeQuery()) {
                    if(!r.next() || !r.getBoolean(1)) {
                        AuditTrail.write(db,null,null,AuditTrail.ProtocolEvent.OAUTH_EXCHANGE_REFUSED,null,correlation);
                        return null;
                    }
                    if(r.getBoolean(2)) proof=new tn.supcom.tupletrace.security.TotpFactor.Proof(proof.factor(),proof.time(),true);
                }
            }
            var distribution = DistributionAccess.forScope(grant.scope());
            if (distribution != null && !distribution.canGrant(directory, db, grant.subject(), grant.organization())) {
                AuditTrail.write(db, null, null, AuditTrail.ProtocolEvent.OAUTH_EXCHANGE_REFUSED, null, correlation);
                return null; // Commit code consumption so an already refused authorization cannot be retried.
            }
            String value = tokens.issueOAuth(db, grant.subject(), grant.organization(), proof, grant.scope());
            var identity = tokens.verify(db, value);
            try (var attach = db.prepareStatement("SELECT tt.oauth_attach(?,?,?::timestamptz)")) {
                attach.setObject(1, grant.codeId());
                attach.setObject(2, identity.tokenId());
                attach.setTimestamp(3, Timestamp.from(identity.expiresAt()));
                try (var rows = attach.executeQuery()) {
                    if (!rows.next() || !rows.getBoolean(1)) throw new SQLException("OAuth token association failed");
                }
            }
            AuditTrail.append(db, identity, AuditTrail.Event.OAUTH_TOKEN_ISSUED, grant.codeId(), correlation);
            return new Token(value, Duration.between(Instant.now(), identity.expiresAt()).toSeconds(), grant.scope());
        });
    }
}
