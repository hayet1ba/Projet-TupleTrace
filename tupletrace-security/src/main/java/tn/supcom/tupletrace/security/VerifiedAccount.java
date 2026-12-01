package tn.supcom.tupletrace.security;

import javax.sql.DataSource;
import java.io.IOException;
import java.net.InetAddress;
import java.security.GeneralSecurityException;
import java.sql.SQLException;
import java.util.UUID;

/** Created only after checking credentials outside JTA; the directory is server-owned. */
public final class VerifiedAccount {
    public record Membership(UUID organization, boolean requiresFactor) {}
    @FunctionalInterface public interface Directory {
        Membership active(UUID subject) throws SQLException;
    }
    public static final class Refusal extends Exception {
        private final int status;
        private final boolean factorRejected;
        private Refusal(int status) { this(status, false); }
        private Refusal(int status, boolean factorRejected) { this.status = status; this.factorRejected = factorRejected; }
        public boolean factorRejected() { return factorRejected; }
        public int status() { return status; }
    }
    private final PasswordAccounts.Result password;
    private final UUID organization;
    private final TotpFactor.Proof proof;

    private VerifiedAccount(PasswordAccounts.Result password, UUID organization, TotpFactor.Proof proof) {
        if (password == null || password.status() != PasswordAccounts.Status.VERIFIED || password.userId() == null
                || organization == null || (proof != null && (proof.factor() == null || proof.time() == null)))
            throw new IllegalArgumentException("Invalid IAM evidence");
        this.password = password;
        this.organization = organization;
        this.proof = proof;
    }

    public UUID subject() { return password.userId(); }
    public UUID organization() { return organization; }
    public TotpFactor.Proof proof() { return proof; }

    public static VerifiedAccount verify(DataSource database, Directory directory, String email, char[] password,
                                        String otp, InetAddress peer, UUID correlation)
            throws SQLException, GeneralSecurityException, IOException, Refusal {
        var result = new PasswordAccounts(database).verify(email, password, peer, correlation);
        if (result.status() == PasswordAccounts.Status.RATE_LIMITED) throw new Refusal(429);
        if (result.status() != PasswordAccounts.Status.VERIFIED) throw new Refusal(401);
        var member = directory.active(result.userId());
        if (member == null) throw new Refusal(401);
        TotpFactor.Proof factor = null;
        if (member.requiresFactor() || otp != null) {
            if (otp == null) throw new Refusal(202);
            factor = otp.length()==43 ? IamCredentials.recover(database,result.userId(),member.organization(),otp,correlation)
                    : TotpFactor.verify(database, result.userId(), member.organization(), otp, correlation);
            if (factor == null) throw new Refusal(401,true);
        }
        return new VerifiedAccount(result, member.organization(), factor);
    }
}
