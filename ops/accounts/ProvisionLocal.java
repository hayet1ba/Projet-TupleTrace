import tn.supcom.tupletrace.security.PasswordAccounts;
import tn.supcom.tupletrace.security.TotpFactor;

import java.io.Console;
import java.sql.Connection;
import java.sql.DriverManager;
import java.util.Arrays;
import java.util.Locale;
import java.util.UUID;

/** Direct operator provisioning of synthetic accounts on the loopback development database only. */
class ProvisionLocal {
    private static final String[] ROLES = {
        "PROPRIETAIRE", "GESTIONNAIRE", "DESTINATAIRE",
        "ENQUETEUR", "ADMINISTRATEUR", "AUDITEUR"
    };

    public static void main(String[] args) {
        try {
            provision(System.console(), args);
            System.out.println("Six synthetic accounts created. Confirm pending factors via OAuth.");
        } catch (Exception failure) {
            System.err.println("Local account provisioning failed");
            System.exit(1);
        }
    }

    private static void provision(Console console, String[] args) throws Exception {
        String url = "jdbc:postgresql://127.0.0.1:5432/tupletrace";
        if (args.length != 0 || console == null || !"local-development".equals(
                console.readLine("Type local-development to confirm the development database: "))) {
            throw new IllegalArgumentException();
        }
        char[][] passwords = new char[ROLES.length][];
        byte[][] seeds = new byte[ROLES.length][];
        try {
            for (int i = 0; i < ROLES.length; i++) {
                passwords[i] = console.readPassword("%s password: ", ROLES[i]);
                if (passwords[i] == null) throw new IllegalArgumentException();
                seeds[i] = decodeSeed(console.readPassword("%s authenticator seed (Base32): ", ROLES[i]));
                for (int j = 0; j < i; j++) {
                    if (Arrays.equals(seeds[i], seeds[j]) || Arrays.equals(passwords[i], passwords[j])) {
                        throw new IllegalArgumentException();
                    }
                }
            }
            try (var db = DriverManager.getConnection(url, "tt_migrator", System.getenv("TT_MIGRATION_PASSWORD"))) {
                db.setAutoCommit(false);
                try {
                    try (var query = db.createStatement(); var result = query.executeQuery("""
                        SELECT current_database() = 'tupletrace'
                               AND current_setting('server_version_num')::int / 10000 = 17
                               AND EXISTS (SELECT FROM tt.flyway_schema_history WHERE version='13' AND success)
                        """)) {
                        if (!result.next() || !result.getBoolean(1)) throw new IllegalStateException();
                    }
                    UUID organization = UUID.randomUUID();
                    insert(db, "INSERT INTO tt.organization(id,name,status) VALUES (?,'Local IAM fixtures','ACTIVE')",
                            organization);
                    for (int i = 0; i < ROLES.length; i++) {
                        UUID user = UUID.randomUUID();
                        String email = ROLES[i].toLowerCase(Locale.ROOT) + "@tupletrace.invalid";
                        insert(db, "INSERT INTO tt.app_user(id,email,organization_id,status) VALUES (?,?,?,'ACTIVE')",
                                user, email, organization);
                        PasswordAccounts.enroll(db, user, passwords[i]);
                        insert(db, "INSERT INTO tt.role_assignment(organization_id,user_id,role_name) VALUES (?,?,?)",
                                organization, user, ROLES[i]);
                        TotpFactor.enroll(db, user, seeds[i]);
                    }
                    db.commit();
                } catch (Exception failure) {
                    db.rollback();
                    throw failure;
                }
            }
        } finally {
            for (char[] password : passwords) if (password != null) Arrays.fill(password, '\0');
            for (byte[] seed : seeds) if (seed != null) Arrays.fill(seed, (byte) 0);
        }
    }

    static byte[] decodeSeed(char[] base32) {
        byte[] seed = new byte[20];
        try {
            if (base32 == null || base32.length != 32) throw new IllegalArgumentException();
            int buffer = 0, bits = 0, index = 0;
            for (char symbol : base32) {
                int value = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(symbol);
                if (value < 0) throw new IllegalArgumentException();
                buffer = (buffer << 5) | value;
                bits += 5;
                if (bits >= 8) {
                    bits -= 8;
                    seed[index++] = (byte) (buffer >>> bits);
                }
            }
            return seed;
        } catch (RuntimeException failure) {
            Arrays.fill(seed, (byte) 0);
            throw failure;
        } finally {
            if (base32 != null) Arrays.fill(base32, '\0');
        }
    }

    private static void insert(Connection db, String sql, Object... values) throws Exception {
        try (var command = db.prepareStatement(sql)) {
            for (int i = 0; i < values.length; i++) command.setObject(i + 1, values[i]);
            if (command.executeUpdate() != 1) throw new IllegalStateException();
        }
    }
}
