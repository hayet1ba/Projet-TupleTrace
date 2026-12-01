package tn.supcom.tupletrace.api;

import java.net.URI;
import java.nio.file.Path;
import java.nio.file.Files;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclEntryFlag;
import java.nio.file.attribute.AclEntryPermission;
import java.nio.file.attribute.AclEntryType;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.EnumSet;
import java.util.List;
import java.util.Properties;
import org.junit.jupiter.api.BeforeEach;
import java.util.HashMap;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import tn.supcom.tupletrace.security.oauth.OAuthSecret;

import static org.junit.jupiter.api.Assertions.*;

class ConfiguredIamDeliveryTest {
    @TempDir Path directory;

    @BeforeEach void protectOutbox() throws Exception {
        directory = directory.toRealPath();
        if (Files.getFileStore(directory).supportsFileAttributeView("posix")) {
            Files.setPosixFilePermissions(directory, PosixFilePermissions.fromString("rwx------"));
        } else {
            var acl = Files.getFileAttributeView(directory, AclFileAttributeView.class);
            acl.setAcl(List.of(AclEntry.newBuilder().setType(AclEntryType.ALLOW).setPrincipal(acl.getOwner())
                    .setFlags(AclEntryFlag.FILE_INHERIT, AclEntryFlag.DIRECTORY_INHERIT)
                    .setPermissions(EnumSet.allOf(AclEntryPermission.class)).build()));
        }
    }

    @Test void defaultsToDisabled() {
        assertNull(ConfiguredIamDelivery.configuration(name -> null));
    }

    @Test void outboxRequiresAnIsolatedProfileAndLoopbackOrigin() {
        var env = new HashMap<>(Map.of("TT_IAM_DELIVERY", "local-outbox",
                "TT_IAM_LINK_ORIGIN", "https://localhost:5173", "TT_IAM_OUTBOX", directory.toString()));
        assertThrows(IllegalArgumentException.class, () -> ConfiguredIamDelivery.configuration(env::get));
        env.put("TT_PROFILE", "isolated-development");
        assertEquals(directory, ConfiguredIamDelivery.configuration(env::get).outbox());
        env.put("TT_IAM_LINK_ORIGIN", "https://example.invalid");
        assertThrows(IllegalArgumentException.class, () -> ConfiguredIamDelivery.configuration(env::get));
    }

    @Test void smtpRejectsInjectedAddressAndUnsafeOrigin() {
        var env = new HashMap<>(Map.of("TT_IAM_DELIVERY", "smtp", "TT_IAM_FROM", "fixture@example.invalid",
                "TT_IAM_LINK_ORIGIN", "http://example.invalid"));
        assertThrows(IllegalArgumentException.class, () -> ConfiguredIamDelivery.configuration(env::get));
        env.put("TT_IAM_LINK_ORIGIN", "https://example.invalid");
        assertNotNull(ConfiguredIamDelivery.configuration(env::get));
        env.put("TT_IAM_FROM", "fixture@example.invalid\r\nBcc: other@example.invalid");
        assertThrows(IllegalArgumentException.class, () -> ConfiguredIamDelivery.configuration(env::get));
    }

    @Test void writesOnlyLocalDeliveryFilesWithoutOpeningMailSession() throws Exception {
        var env = Map.of("TT_IAM_DELIVERY", "local-outbox", "TT_PROFILE", "isolated-development",
                "TT_IAM_LINK_ORIGIN", "https://localhost:5173", "TT_IAM_OUTBOX", directory.toString());
        var delivery = new ConfiguredIamDelivery(env::get, () -> { throw new AssertionError("SMTP lookup"); });
        assertTrue(delivery.available());
        var token = OAuthSecret.generate();
        delivery.deliver("fixture@example.invalid", "invite", token);
        delivery.deliver("fixture@example.invalid", "reset", token);
        try (var files = Files.list(directory)) {
            var messages = files.toList();
            assertEquals(2, messages.size());
            var lines = new java.util.HashSet<String>();
            for (Path message : messages) {
                var content = Files.readAllLines(message);
                assertEquals("fixture@example.invalid", content.getFirst());
                lines.add(content.get(1));
                if (Files.getFileStore(message).supportsFileAttributeView("posix")) {
                    assertEquals(PosixFilePermissions.fromString("rw-------"), Files.getPosixFilePermissions(message));
                } else {
                    var acl = Files.getFileAttributeView(message, AclFileAttributeView.class);
                    var owner = acl.getOwner();
                    assertTrue(acl.getAcl().stream().filter(entry -> entry.type() == AclEntryType.ALLOW)
                            .allMatch(entry -> entry.principal().equals(owner)));
                }
            }
            assertEquals(java.util.Set.of(
                    ConfiguredIamDelivery.link(URI.create("https://localhost:5173"), "invite", token),
                    ConfiguredIamDelivery.link(URI.create("https://localhost:5173"), "reset", token)), lines);
        }
    }

    @Test void rejectsAnOutboxWithoutPrivateInheritablePermissions() throws Exception {
        if (Files.getFileStore(directory).supportsFileAttributeView("posix")) {
            Files.setPosixFilePermissions(directory, PosixFilePermissions.fromString("rwxr-x---"));
        } else {
            var acl = Files.getFileAttributeView(directory, AclFileAttributeView.class);
            acl.setAcl(List.of(AclEntry.newBuilder().setType(AclEntryType.ALLOW).setPrincipal(acl.getOwner())
                    .setPermissions(EnumSet.allOf(AclEntryPermission.class)).build()));
        }
        var env = Map.of("TT_IAM_DELIVERY", "local-outbox", "TT_PROFILE", "isolated-development",
                "TT_IAM_LINK_ORIGIN", "https://localhost:5173", "TT_IAM_OUTBOX", directory.toString());
        assertFalse(new ConfiguredIamDelivery(env::get, () -> null).available());
    }

    @Test void smtpAvailabilityRejectsMissingOrWrongTypeJndiBinding() {
        var env = Map.of("TT_IAM_DELIVERY", "smtp", "TT_IAM_FROM", "fixture@example.invalid",
                "TT_IAM_LINK_ORIGIN", "https://example.invalid");
        var missing = new ConfiguredIamDelivery(env::get, () -> { throw new javax.naming.NameNotFoundException(); });
        assertFalse(missing.available());
        var wrong = new ConfiguredIamDelivery(env::get, Object::new);
        assertFalse(wrong.available());
        var error = assertThrows(IllegalStateException.class,
                () -> wrong.deliver("fixture@example.invalid", "reset", OAuthSecret.generate()));
        assertEquals("IAM delivery unavailable", error.getMessage());
        assertNull(error.getCause());
    }

    @Test void validatesSmtpSettingsWithoutOpeningAConnection() {
        var good = new Properties();
        good.setProperty("mail.transport.protocol", "smtp");
        good.setProperty("mail.smtp.host", "smtp.example.invalid");
        for (String switchName : List.of("auth", "starttls.enable", "starttls.required", "ssl.checkserveridentity")) {
            good.setProperty("mail.smtp." + switchName, "true");
        }
        for (String timeout : List.of("connectiontimeout", "timeout", "writetimeout")) {
            good.setProperty("mail.smtp." + timeout, "1000");
        }
        assertDoesNotThrow(() -> ConfiguredIamDelivery.validateSmtp(good, false));
        assertThrows(IllegalStateException.class, () -> ConfiguredIamDelivery.validateSmtp(good, true));
        for (var invalid : Map.of("mail.smtp.host", "", "mail.smtp.starttls.required", "false",
                "mail.smtp.ssl.checkserveridentity", "false", "mail.smtp.timeout", "99999",
                "mail.smtp.ssl.trust", "*", "mail.smtp.socketFactory.class", "Override").entrySet()) {
            var settings = new Properties(good);
            settings.setProperty(invalid.getKey(), invalid.getValue());
            assertThrows(IllegalStateException.class, () -> ConfiguredIamDelivery.validateSmtp(settings, false));
        }
    }

    @Test void linksKeepTheSecretInTheFragment() {
        var origin = URI.create("https://example.invalid");
        var secret = OAuthSecret.generate();
        for (String purpose : new String[]{"invite", "reset"}) {
            var link = URI.create(ConfiguredIamDelivery.link(origin, purpose, secret));
            assertNull(link.getRawQuery());
            assertEquals("token=" + secret.value(), link.getRawFragment());
            assertFalse(link.getRawPath().contains(secret.value()));
            assertEquals(purpose.equals("invite") ? "/iam/activate" : "/iam/reset", link.getRawPath());
        }
        assertThrows(IllegalArgumentException.class, () -> ConfiguredIamDelivery.link(origin, "other", secret));
    }
}
