import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.security.*;
import java.sql.*;
import java.util.Arrays;
import java.util.UUID;

/** Offline operator only. V7 has no key version, so all writers and readers must be stopped. */
class RewrapTotp {
    private static final SecureRandom RANDOM = new SecureRandom();

    private static String required(String name) {
        String value = System.getenv(name);
        if (value == null || value.isBlank()) throw new IllegalArgumentException(name);
        return value;
    }

    static SecretKey load(Path path) throws Exception {
        if (!path.isAbsolute()) throw new IllegalArgumentException("Absolute path required");
        char[] password = required("TT_KEYSTORE_PASSWORD").toCharArray();
        try (var in = Files.newInputStream(path, LinkOption.NOFOLLOW_LINKS)) {
            var store = KeyStore.getInstance("PKCS12");
            store.load(in, password);
            if (!(store.getKey("tt-totp", password) instanceof SecretKey key)
                    || !"AES".equals(key.getAlgorithm())) throw new KeyStoreException();
            return key;
        } finally {
            Arrays.fill(password, (char) 0);
        }
    }

    private static byte[] transform(SecretKey key, int mode, byte[] nonce, byte[] aad, byte[] input)
            throws GeneralSecurityException {
        var cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(mode, key, new GCMParameterSpec(128, nonce));
        cipher.updateAAD(aad);
        return mode == Cipher.DECRYPT_MODE ? cipher.doFinal(input, 12, input.length - 12) : cipher.doFinal(input);
    }

    private static byte[] rewrap(SecretKey oldKey, SecretKey newKey, UUID user, UUID factor, byte[] sealed)
            throws GeneralSecurityException {
        byte[] aad = (user + ":" + factor).getBytes(StandardCharsets.US_ASCII);
        byte[] seed = transform(oldKey, Cipher.DECRYPT_MODE, Arrays.copyOf(sealed, 12), aad, sealed);
        try {
            byte[] nonce = new byte[12];
            RANDOM.nextBytes(nonce);
            byte[] result = ByteBuffer.allocate(48).put(nonce)
                    .put(transform(newKey, Cipher.ENCRYPT_MODE, nonce, aad, seed)).array();
            byte[] check = transform(newKey, Cipher.DECRYPT_MODE, nonce, aad, result);
            try {
                if (!MessageDigest.isEqual(seed, check)) throw new GeneralSecurityException();
                return result;
            } finally {
                Arrays.fill(check, (byte) 0);
            }
        } finally {
            Arrays.fill(seed, (byte) 0);
        }
    }

    static long run(Connection db, SecretKey oldKey, SecretKey newKey, boolean apply) throws Exception {
        if (!db.getAutoCommit()) throw new SQLException("Dedicated connection required");
        byte[] a = oldKey.getEncoded(), b = newKey.getEncoded();
        try {
            if (a == null || b == null || a.length != 32 || b.length != 32 || MessageDigest.isEqual(a, b))
                throw new KeyStoreException("Distinct AES-256 keys required");
        } finally {
            if (a != null) Arrays.fill(a, (byte) 0);
            if (b != null) Arrays.fill(b, (byte) 0);
        }
        db.setAutoCommit(false);
        long count = 0;
        try {
            try (var query = db.createStatement();
                 var change = db.prepareStatement("UPDATE tt.totp_factor SET ciphertext=? WHERE user_id=? AND factor_id=?")) {
                query.execute("LOCK TABLE tt.totp_factor IN SHARE ROW EXCLUSIVE MODE NOWAIT");
                query.setFetchSize(128);
                try (var rows = query.executeQuery("SELECT user_id,factor_id,ciphertext FROM tt.totp_factor ORDER BY user_id")) {
                    while (rows.next()) {
                        UUID user = rows.getObject(1, UUID.class), factor = rows.getObject(2, UUID.class);
                        byte[] replacement = rewrap(oldKey, newKey, user, factor, rows.getBytes(3));
                        if (apply) {
                            change.setBytes(1, replacement);
                            change.setObject(2, user);
                            change.setObject(3, factor);
                            if (change.executeUpdate() != 1) throw new SQLException("Factor mismatch");
                        }
                        count++;
                    }
                }
            }
        } catch (Exception failure) {
            try { db.rollback(); } catch (SQLException cleanup) { failure.addSuppressed(cleanup); }
            throw failure;
        }
        if (apply) db.commit();
        else db.rollback();
        return count;
    }

    public static void main(String[] args) {
        if (args.length != 2 || !(args[0].equals("--check") || args[0].equals("--apply"))) {
            System.err.println("Usage: RewrapTotp --check|--apply ABSOLUTE_NEW_P12");
            System.exit(2);
        }
        try (var db = DriverManager.getConnection(required("TT_JDBC_URL"), "tt_migrator",
                required("TT_MIGRATION_PASSWORD"))) {
            var current = load(Path.of(required("TT_KEY_DIR"), "totp.p12"));
            var next = load(Path.of(args[1]));
            long count = run(db, current, next, args[0].equals("--apply"));
            System.out.println("TOTP " + args[0] + " confirmed, factors=" + count);
        } catch (Exception failure) {
            System.err.println("TOTP operation unconfirmed (" + failure.getClass().getSimpleName()
                    + "). Keep both stores and reconcile before restart.");
            System.exit(1);
        }
    }
}
