package tn.supcom.tupletrace.probe;

import jakarta.annotation.PostConstruct;
import jakarta.annotation.Resource;
import jakarta.ejb.Singleton;
import jakarta.ejb.Startup;
import jakarta.ejb.TransactionAttribute;
import jakarta.ejb.TransactionAttributeType;
import tn.supcom.tupletrace.security.AccessTokens;
import tn.supcom.tupletrace.security.PasswordAccounts;

import javax.sql.DataSource;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.util.UUID;

/** Déploiement de test éphémère. Aucun point d'entrée HTTP. */
@Singleton
@Startup
@TransactionAttribute(TransactionAttributeType.NOT_SUPPORTED)
public class RestartProbe {
    @Resource(lookup = "java:/jdbc/TupleTraceDS")
    private DataSource database;

    private static void verifyArgon2Origin() throws ClassNotFoundException {
        var hasher = Class.forName("tn.supcom.tupletrace.security.PasswordHasher", false,
                PasswordAccounts.class.getClassLoader());
        var generator = Class.forName("org.bouncycastle.crypto.generators.Argon2BytesGenerator", false,
                hasher.getClassLoader());
        var source = generator.getProtectionDomain().getCodeSource();
        if (generator.getClassLoader() != hasher.getClassLoader() || source == null
                || !source.getLocation().getPath().replaceAll("/+$", "")
                        .endsWith("/WEB-INF/lib/bcprov-lts8on-2.73.13.jar")) {
            throw new IllegalStateException("Expected the packaged Bouncy Castle LTS implementation");
        }
    }

    @PostConstruct
    public void test() {
        var tokens = new AccessTokens(database, Path.of(System.getenv("TT_KEY_DIR")),
                () -> System.getenv("TT_KEYSTORE_PASSWORD").toCharArray(),
                System.getenv("TT_TOKEN_ISSUER"), System.getenv("TT_TOKEN_AUDIENCE"), Clock.systemUTC());
        Path directory = Path.of(System.getenv("TT_PROBE_DIR"));
        Path previous = directory.resolve("access-token");
        try {
            verifyArgon2Origin();
            if (Files.exists(previous)) {
                var identity = tokens.verify(Files.readString(previous));
                tokens.verify(tokens.issue(identity.subject()));
                Files.createFile(directory.resolve("verified"));
            } else {
                var check = new PasswordAccounts(database).verify("ci-probe@example.invalid",
                        UUID.randomUUID().toString().toCharArray(), java.net.InetAddress.getLoopbackAddress(),
                        UUID.randomUUID());
                if (check.status() != PasswordAccounts.Status.DENIED) {
                    throw new IllegalStateException("Unexpected password check result");
                }
                UUID subject;
                try (var db = database.getConnection(); var query = db.createStatement();
                     var rows = query.executeQuery("""
                             SELECT u.id FROM tt.app_user u JOIN tt.organization o ON o.id=u.organization_id
                             WHERE current_database()='tupletrace_test' AND u.status='ACTIVE' AND o.status='ACTIVE'
                             ORDER BY u.id LIMIT 1
                             """)) {
                    if (!rows.next()) throw new IllegalStateException("Missing disposable account");
                    subject = rows.getObject(1, UUID.class);
                }
                String token = tokens.issue(subject);
                tokens.verify(token);
                Files.writeString(previous, token, java.nio.file.StandardOpenOption.CREATE_NEW);
            }
        } catch (Exception failure) {
            throw new IllegalStateException("Access-token restart check failed", failure);
        }
    }
}
