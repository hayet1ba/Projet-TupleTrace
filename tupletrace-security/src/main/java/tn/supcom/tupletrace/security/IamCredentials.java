package tn.supcom.tupletrace.security;

import java.nio.charset.StandardCharsets;
import java.security.*;
import java.sql.*;
import java.util.*;

/** High-entropy single-use credentials. Passwords continue to use the established Argon2id profile. */
public final class IamCredentials {
    private IamCredentials() {}

    public static byte[] digest(String secret) {
        if (secret == null || !tn.supcom.tupletrace.security.oauth.Pkce.validChallenge(secret))
            throw new IllegalArgumentException("Invalid credential");
        try { return MessageDigest.getInstance("SHA-256").digest(secret.getBytes(StandardCharsets.US_ASCII)); }
        catch (NoSuchAlgorithmException impossible) { throw new IllegalStateException(impossible); }
    }

    public static boolean redeem(Connection db,String purpose,String secret,char[] password,UUID correlation) throws SQLException {
        if (!PasswordHasher.accepts(password)) return false;
        byte[] d = digest(secret);
        try (var pre = db.prepareStatement("SELECT tt.iam_ticket_ready(?,?)")) {
            pre.setString(1,purpose);
            pre.setBytes(2,d);
            try(var r=pre.executeQuery()) { if(!r.next() || !r.getBoolean(1)) return false; }
        }
        byte[] salt=PasswordHasher.newSalt();
        byte[] verifier=PasswordHasher.derive(password,salt);
        try (var q=db.prepareStatement("SELECT tt.iam_redeem(?,?,?,?,?)")) {
            q.setString(1,purpose); q.setBytes(2,d); q.setBytes(3,salt); q.setBytes(4,verifier); q.setObject(5,correlation);
            try(var r=q.executeQuery()) { return r.next() && r.getBoolean(1); }
        } finally { Arrays.fill(verifier,(byte)0); }
    }

    static TotpFactor.Proof recover(javax.sql.DataSource source,UUID u,UUID org,String code,UUID correlation) throws SQLException {
        byte[] d;
        try { d=digest(code); } catch(IllegalArgumentException malformed) { return null; }
        try(var db=source.getConnection();var q=db.prepareStatement("SELECT tt.iam_recover(?,?,?,?),date_trunc('second',clock_timestamp())")) {
            q.setObject(1,u); q.setObject(2,org); q.setBytes(3,d); q.setObject(4,correlation);
            try(var r=q.executeQuery()) {
                if(!r.next()) return null;
                UUID factor=r.getObject(1,UUID.class);
                return factor==null ? null : new TotpFactor.Proof(factor,r.getTimestamp(2).toInstant(),true);
            }
        }
    }
}
