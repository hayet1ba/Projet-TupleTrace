package tn.supcom.tupletrace.api;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.mail.Message;
import jakarta.mail.Session;
import jakarta.mail.Transport;
import jakarta.mail.internet.InternetAddress;
import jakarta.mail.internet.MimeMessage;

import javax.naming.InitialContext;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.LinkOption;
import java.nio.file.attribute.AclEntryType;
import java.nio.file.attribute.AclEntryFlag;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Properties;
import java.util.Set;
import java.nio.ByteBuffer;
import java.nio.file.OpenOption;
import java.nio.file.StandardOpenOption;
import java.util.UUID;
import java.util.function.Function;

import tn.supcom.tupletrace.security.oauth.OAuthSecret;

/** Sends only to the account address via a deployment-selected transport. */
@ApplicationScoped
public class ConfiguredIamDelivery implements IamDelivery {
    private final Function<String, String> environment;
    private final MailLookup mailLookup;

    public ConfiguredIamDelivery() {
        this(System::getenv, ConfiguredIamDelivery::lookupMail);
    }

    ConfiguredIamDelivery(Function<String, String> environment, MailLookup mailLookup) {
        this.environment = environment;
        this.mailLookup = mailLookup;
    }

    @FunctionalInterface
    interface MailLookup {
        Object lookup() throws Exception;
    }

    @Override
    public boolean available() {
        try {
            var config = configuration(environment);
            if (config == null) return false;
            if (config.outbox() == null) smtpSession();
            return true;
        } catch (Exception unavailable) {
            return false;
        }
    }

    @Override
    public void deliver(String recipient, String purpose, OAuthSecret secret) {
        try {
            var config = configuration(environment);
            if (config == null) throw new IllegalStateException();
            var address = address(recipient);
            String body = link(config.origin(), purpose, secret) + "\n";
            if (config.outbox() != null) {
                writeOutbox(config.outbox(), address.getAddress() + "\n" + body);
            } else {
                send(smtpSession(), config, address, body);
            }
        } catch (Exception failure) {
            // Jakarta Mail and filesystem exceptions can contain addresses and credential material.
            throw new IllegalStateException("IAM delivery unavailable");
        }
    }

    private static Object lookupMail() throws Exception {
        var naming = new InitialContext();
        try {
            return naming.lookup("java:/mail/TupleTraceIam");
        } finally {
            naming.close();
        }
    }

    private Session smtpSession() throws Exception {
        if (!(mailLookup.lookup() instanceof Session session)) throw new IllegalStateException();
        validateSmtp(session.getProperties(), session.getDebug());
        return session;
    }

    static void validateSmtp(Properties properties, boolean debug) {
        // Lookup and validation are local. Connections are opened only by deliver().
        if (debug || Boolean.parseBoolean(properties.getProperty("mail.debug")) || !"smtp".equals(properties.getProperty("mail.transport.protocol"))
                || !enabled(properties, "auth") || !enabled(properties, "starttls.enable")
                || !enabled(properties, "starttls.required") || !enabled(properties, "ssl.checkserveridentity")
                || properties.getProperty("mail.smtp.host", "").isBlank()
                || java.util.stream.Stream.concat(properties.stringPropertyNames().stream(),
                        properties.keySet().stream().map(Object::toString))
                    .anyMatch(key -> key.startsWith("mail.smtp.socketFactory")
                            || key.startsWith("mail.smtp.ssl.socketFactory")
                            || key.equals("mail.smtp.ssl.trust"))) {
            throw new IllegalStateException();
        }
        for (String timeout : new String[]{"connectiontimeout", "timeout", "writetimeout"}) {
            int millis = Integer.parseInt(properties.getProperty("mail.smtp." + timeout));
            if (millis < 1 || millis > 10_000) throw new IllegalStateException();
        }
    }

    private static void send(Session session, Configuration config, InternetAddress recipient, String body)
            throws Exception {
        var mail = new MimeMessage(session);
        mail.setFrom(config.sender());
        mail.setRecipient(Message.RecipientType.TO, recipient);
        mail.setSubject("TupleTrace - account action", StandardCharsets.UTF_8.name());
        mail.setText(body, StandardCharsets.UTF_8.name());
        Transport.send(mail);
    }

    private static boolean enabled(Properties properties, String property) {
        return Boolean.parseBoolean(properties.getProperty("mail.smtp." + property));
    }

    private static void writeOutbox(Path outbox, String contents) throws Exception {
        Path file = outbox.resolve(UUID.randomUUID() + ".txt");
        var bytes = ByteBuffer.wrap(contents.getBytes(StandardCharsets.UTF_8));
        Set<OpenOption> options = Set.of(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
        var posix = Files.getFileAttributeView(outbox, PosixFileAttributeView.class);
        var attributes = posix == null ? new java.nio.file.attribute.FileAttribute<?>[0]
                : new java.nio.file.attribute.FileAttribute<?>[]{
                    PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------"))};
        try (var channel = Files.newByteChannel(file, options, attributes)) {
            while (bytes.hasRemaining()) channel.write(bytes);
        }
    }

    private static boolean privateOutbox(Path directory) {
        if (!directory.isAbsolute() || !Files.isDirectory(directory, LinkOption.NOFOLLOW_LINKS)
                || !Files.isWritable(directory)) return false;
        try {
            if (!directory.normalize().equals(directory.toRealPath())) return false;
            var posix = Files.getFileAttributeView(directory, PosixFileAttributeView.class);
            if (posix != null) {
                return posix.readAttributes().permissions().equals(PosixFilePermissions.fromString("rwx------"));
            }
            var acl = Files.getFileAttributeView(directory, AclFileAttributeView.class);
            if (acl == null) return false;
            var owner = acl.getOwner();
            var permissions = acl.getAcl();
            return permissions.stream().noneMatch(entry ->
                    entry.type() == AclEntryType.ALLOW && !owner.equals(entry.principal()))
                    && permissions.stream().anyMatch(entry -> entry.type() == AclEntryType.ALLOW
                        && owner.equals(entry.principal()) && entry.flags().contains(AclEntryFlag.FILE_INHERIT));
        } catch (java.io.IOException unavailable) {
            return false;
        }
    }

    static Configuration configuration(Function<String, String> get) {
        String mode = get.apply("TT_IAM_DELIVERY");
        if (mode == null || mode.equals("disabled")) return null;
        URI origin = URI.create(get.apply("TT_IAM_LINK_ORIGIN"));
        if (!"https".equals(origin.getScheme()) || origin.getHost() == null || origin.getRawUserInfo() != null
                || !origin.getRawPath().isEmpty() || origin.getRawQuery() != null || origin.getRawFragment() != null
                || origin.getPort() == 0 || origin.getPort() > 65535) {
            throw new IllegalArgumentException("Expected an HTTPS origin");
        }
        if ("smtp".equals(mode) && !"isolated-development".equals(get.apply("TT_PROFILE"))) {
            return new Configuration(origin, address(get.apply("TT_IAM_FROM")), null);
        }
        if ("local-outbox".equals(mode) && "isolated-development".equals(get.apply("TT_PROFILE"))
                && ("127.0.0.1".equals(origin.getHost()) || "localhost".equals(origin.getHost())
                || "[::1]".equals(origin.getHost()))) {
            Path outbox = Path.of(get.apply("TT_IAM_OUTBOX"));
            if (privateOutbox(outbox)) {
                return new Configuration(origin, null, outbox);
            }
        }
        throw new IllegalArgumentException("Invalid IAM transport configuration");
    }

    private static InternetAddress address(String value) {
        try {
            if (value == null || value.chars().anyMatch(Character::isISOControl)) throw new IllegalArgumentException();
            var address = new InternetAddress(value, true);
            address.validate();
            if (!value.equals(address.getAddress()) || address.isGroup()) throw new IllegalArgumentException();
            return address;
        } catch (jakarta.mail.internet.AddressException invalid) {
            throw new IllegalArgumentException("Invalid IAM address");
        }
    }

    static String link(URI origin, String purpose, OAuthSecret secret) {
        String action = switch (purpose) {
            case "invite" -> "activate";
            case "reset" -> "reset";
            default -> throw new IllegalArgumentException("Invalid IAM action");
        };
        return origin.toASCIIString() + "/iam/" + action + "#token=" + secret.value();
    }

    record Configuration(URI origin, InternetAddress sender, Path outbox) {}
}
