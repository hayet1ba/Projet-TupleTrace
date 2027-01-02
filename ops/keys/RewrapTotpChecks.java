import org.postgresql.ds.PGSimpleDataSource;
import tn.supcom.tupletrace.security.TotpFactor;

import javax.crypto.AEADBadTagException;
import java.nio.file.Path;
import java.security.KeyStoreException;
import java.security.SecureRandom;
import java.sql.*;
import java.time.Instant;
import java.util.UUID;

/** Only on a freshly migrated disposable database and two disposable PKCS#12 files. */
class RewrapTotpChecks {
    private static void check(boolean condition) {
        if (!condition) throw new AssertionError("TOTP rotation invariant failed");
    }

    private static String snapshot(Connection db, String projection) throws SQLException {
        try (var s = db.createStatement();
             var r = s.executeQuery("SELECT jsonb_agg(" + projection + " ORDER BY user_id)::text FROM tt.totp_factor f")) {
            r.next();
            return r.getString(1);
        }
    }

    public static void main(String[] args) throws Exception {
        var directory = Path.of(System.getenv("TT_KEY_DIR"));
        var oldKey = RewrapTotp.load(directory.resolve("totp.p12"));
        var next = RewrapTotp.load(directory.resolve("next.p12"));
        var source = new PGSimpleDataSource();
        source.setUrl(System.getenv("TT_JDBC_URL"));
        source.setUser("tt_app");
        source.setPassword(System.getenv("TT_APP_PASSWORD"));
        try (var db = DriverManager.getConnection(System.getenv("TT_JDBC_URL"), "tt_migrator",
                System.getenv("TT_MIGRATION_PASSWORD")); var sql = db.createStatement()) {
            try (var rows = sql.executeQuery("SELECT current_database(),count(*) FROM tt.organization")) {
                check(rows.next() && "tupletrace_test".equals(rows.getString(1)) && rows.getLong(2) == 0);
            }
            UUID org = UUID.randomUUID();
            sql.executeUpdate("INSERT INTO tt.organization(id,name,status) VALUES ('" + org + "','test','ACTIVE')");
            var random = new SecureRandom();
            byte[] seed = new byte[20];
            UUID user = null;
            try (var insert = db.prepareStatement("INSERT INTO tt.app_user(id,email,organization_id,status) VALUES (?,?,?,'ACTIVE')")) {
                for (int i = 0; i < 130; i++) {
                    user = UUID.randomUUID();
                    insert.setObject(1, user);
                    insert.setString(2, user + "@example.invalid");
                    insert.setObject(3, org);
                    insert.executeUpdate();
                    random.nextBytes(seed);
                    TotpFactor.enroll(db, user, seed);
                }
            }
            sql.executeUpdate("UPDATE tt.totp_factor SET failures=2,last_step=1 WHERE user_id IN "
                    + "(SELECT user_id FROM tt.totp_factor ORDER BY user_id LIMIT 65)");
            String original = snapshot(db, "to_jsonb(f)");
            String metadata = snapshot(db, "to_jsonb(f)-'ciphertext'");
            try {
                RewrapTotp.run(db, oldKey, oldKey, true);
                throw new AssertionError("Same key accepted");
            } catch (KeyStoreException expected) { /* identical keys */ }
            check(RewrapTotp.run(db, oldKey, next, false) == 130);
            db.setAutoCommit(true);
            check(original.equals(snapshot(db, "to_jsonb(f)")));
            String flip = "UPDATE tt.totp_factor SET ciphertext=set_byte(ciphertext,47,get_byte(ciphertext,47) # 1) "
                    + "WHERE user_id=(SELECT user_id FROM tt.totp_factor ORDER BY user_id DESC LIMIT 1)";
            check(sql.executeUpdate(flip) == 1);
            try {
                RewrapTotp.run(db, oldKey, next, true);
                throw new AssertionError("Corrupt tag accepted");
            } catch (AEADBadTagException expected) { /* rollback after 129 rows */ }
            db.setAutoCommit(true);
            check(sql.executeUpdate(flip) == 1);
            check(original.equals(snapshot(db, "to_jsonb(f)")));
            check(RewrapTotp.run(db, oldKey, next, true) == 130);
            db.setAutoCommit(true);
            check(metadata.equals(snapshot(db, "to_jsonb(f)-'ciphertext'")));
            check(!original.equals(snapshot(db, "to_jsonb(f)")));
            check(RewrapTotp.run(db, next, oldKey, true) == 130);
            db.setAutoCommit(true);
            check(metadata.equals(snapshot(db, "to_jsonb(f)-'ciphertext'")));
            String otp = TotpFactor.code(seed, Instant.now().getEpochSecond() / 30);
            check(TotpFactor.verify(source, user, org, otp) != null);
            check(TotpFactor.verify(source, user, org, otp) == null);
            System.out.println("130 factors, check, rollback, rewrap, reverse, TOTP and replay OK");
        }
    }
}
