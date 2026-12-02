package tn.supcom.tupletrace.api.distribution;

import org.junit.jupiter.api.Test;
import tn.supcom.tupletrace.api.AuditTrail;
import tn.supcom.tupletrace.api.dataset.BusinessTransactions;
import tn.supcom.tupletrace.api.distribution.DistributionException.Reason;
import tn.supcom.tupletrace.domain.distribution.NewDownloadLink;
import tn.supcom.tupletrace.domain.distribution.RecipientCopy;
import tn.supcom.tupletrace.domain.distribution.StoredCopy;
import tn.supcom.tupletrace.security.AccessTokens;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

/** Règles du service des copies, sans base ni WildFly : ordre des étapes, audit, refus uniformes. */
class CopyServiceTest {
    private static final String JSON = "application/json";
    private static final byte[] CONTENT = "id,t\n1,21.38\n2,19.00\n".getBytes(StandardCharsets.UTF_8);

    private final UUID org = UUID.randomUUID();
    private final UUID user = UUID.randomUUID();
    private final UUID otherUser = UUID.randomUUID();
    private final UUID copyId = UUID.randomUUID();
    private final UUID otherCopy = UUID.randomUUID();
    private final UUID correlation = UUID.randomUUID();
    private final AccessTokens.Identity who = new AccessTokens.Identity(user, UUID.randomUUID(),
            Instant.now().plusSeconds(600), org, null, "copies:download");

    private final List<String> log = new ArrayList<>();
    private final Memory store = new Memory();
    private final Transactions transactions = new Transactions();
    private byte[] stored = CONTENT.clone();
    private byte[] secondRead;
    private boolean unreadable;
    private final CopyService service = new CopyService(store, () -> copy -> {
        log.add("open");
        if (unreadable) {
            throw new GeneralSecurityException("tag invalide (test)");
        }
        boolean first = log.stream().filter("open"::equals).count() == 1;
        return new ByteArrayInputStream(!first && secondRead != null ? secondRead : stored);
    });

    CopyServiceTest() throws Exception {
        var sha = MessageDigest.getInstance("SHA-256").digest(CONTENT);
        store.copies.put(copyId, new Entry(user, new StoredCopy(copyId, org, UUID.randomUUID(), UUID.randomUUID(), sha,
                UUID.randomUUID() + ".ttseg", 1, 1), new RecipientCopy(copyId, "mesures.csv", 2, 3)));
        store.copies.put(otherCopy, new Entry(otherUser, new StoredCopy(otherCopy, org, UUID.randomUUID(),
                UUID.randomUUID(), sha, UUID.randomUUID() + ".ttseg", 1, 1), new RecipientCopy(otherCopy, "x.csv", 1, 1)));
    }

    private record Entry(UUID owner, StoredCopy stored, RecipientCopy view) {}

    /** Faux stockage : journal « n:opération », n étant le numéro de la transaction. */
    private final class Memory implements CopyStore {
        final Map<UUID, Entry> copies = new HashMap<>();
        final Map<UUID, byte[]> links = new HashMap<>();
        String failLink;
        boolean consumeRefuses;

        private void op(String what) {
            log.add(transactions.number + ":" + what);
        }

        @Override
        public List<RecipientCopy> copies(Connection db, UUID organization, UUID account) {
            op("copies");
            return copies.values().stream().filter(e -> e.owner().equals(account)).map(Entry::view).toList();
        }

        @Override
        public Optional<StoredCopy> copy(Connection db, UUID organization, UUID account, UUID copy) {
            op("copy");
            var entry = copies.get(copy);
            return entry != null && entry.owner().equals(account) && organization.equals(org)
                    ? Optional.of(entry.stored()) : Optional.empty();
        }

        @Override
        public boolean exists(Connection db, UUID organization, UUID copy) {
            op("exists");
            return organization.equals(org) && copies.containsKey(copy);
        }

        @Override
        public Instant insertLink(Connection db, NewDownloadLink link) throws SQLException {
            op("link");
            if (failLink != null) {
                throw new SQLException("refus (test)", failLink);
            }
            links.put(link.copyId(), link.tokenSha256());
            return Instant.parse("2026-12-03T10:00:00Z");
        }

        @Override
        public boolean linkLooksUsable(Connection db, UUID organization, UUID copy, byte[] tokenSha256) {
            op("precheck");
            return links.containsKey(copy) && Arrays.equals(links.get(copy), tokenSha256);
        }

        @Override
        public Optional<UUID> consume(Connection db, UUID organization, UUID actor, UUID copy, byte[] tokenSha256,
                                      UUID corr) {
            op("consume");
            return consumeRefuses ? Optional.empty() : Optional.of(UUID.randomUUID());
        }

        @Override
        public void audit(Connection db, AccessTokens.Identity identity, AuditTrail.Event event, UUID target, UUID corr) {
            op("audit " + event + " " + (target == null ? "null" : target.equals(copyId) ? "copy"
                    : target.equals(otherCopy) ? "otherCopy" : target));
        }
    }

    private final class Transactions implements BusinessTransactions {
        int number;

        @Override
        public <T> T run(Work<T> work) throws Exception {
            number++;
            T result = work.run(null);
            log.add("commit " + number);
            return result;
        }
    }

    private static InputStream body(String text) {
        return new ByteArrayInputStream(text.getBytes(StandardCharsets.UTF_8));
    }

    private String createLink() {
        return service.createLink(transactions, who, correlation, copyId, JSON, body("{\"maxUses\":2,\"ttlMinutes\":60}"))
                .token();
    }

    private static Reason reason(Runnable action) {
        return assertThrows(DistributionException.class, action::run).reason();
    }

    @Test
    void aRecipientListsOnlyItsOwnCopies() {
        var copies = service.list(transactions, who);
        assertEquals(List.of(copyId), copies.stream().map(RecipientCopy::id).toList());
    }

    @Test
    void aLinkTokenIsReturnedOnceAndOnlyItsHashIsStored() {
        var created = service.createLink(transactions, who, correlation, copyId, JSON,
                body("{\"maxUses\":2,\"ttlMinutes\":60}"));
        assertEquals(DownloadTokens.TEXT_LENGTH, created.token().length());
        assertArrayEquals(DownloadTokens.hashOf(created.token()).orElseThrow(), store.links.get(copyId));
        assertFalse(created.toString().contains(created.token()));
        assertEquals(2, created.maxUses());
        assertEquals(List.of("1:copy", "1:link", "1:audit DOWNLOAD_LINK_CREATED copy", "commit 1"), log);
        var json = DistributionJson.link(created);
        assertEquals(List.of("id", "token", "maxUses", "expiresAt"), List.copyOf(json.keySet()));
        assertEquals("2026-12-03T10:00:00Z", json.get("expiresAt"));
    }

    @Test
    void anotherAccountsCopyOrAnInvalidBodyGetsNoLink() {
        assertEquals(Reason.NOT_FOUND, reason(() -> service.createLink(transactions, who, correlation, otherCopy, JSON,
                body("{\"maxUses\":1,\"ttlMinutes\":5}"))));
        assertEquals(Reason.INVALID_REQUEST, reason(() -> service.createLink(transactions, who, correlation, copyId,
                JSON, body(""))));
        assertEquals(Reason.NOT_JSON, reason(() -> service.createLink(transactions, who, correlation, copyId,
                "text/plain", body("x"))));
        for (var invalid : List.of("{\"maxUses\":0,\"ttlMinutes\":5}", "{\"maxUses\":11,\"ttlMinutes\":5}",
                "{\"maxUses\":1,\"ttlMinutes\":0}", "{\"maxUses\":1,\"ttlMinutes\":1441}")) {
            assertEquals(Reason.UNPROCESSABLE, reason(() -> service.createLink(transactions, who, correlation, copyId,
                    JSON, body(invalid))), invalid);
        }
        assertEquals(Reason.INVALID_REQUEST, reason(() -> service.createLink(transactions, who, correlation, copyId,
                JSON, body("{\"maxUses\":1}"))));
        assertTrue(store.links.isEmpty());
        assertTrue(log.stream().noneMatch(line -> line.contains("audit")));
    }

    @Test
    void databaseRefusalsOfALinkAreTranslated() {
        store.failLink = "23514";
        assertEquals(Reason.CONFLICT, reason(this::createLink));
        store.failLink = "42501";
        assertEquals(Reason.NOT_FOUND, reason(this::createLink));
        store.failLink = "23503";
        assertEquals(Reason.NOT_FOUND, reason(this::createLink));
        store.failLink = "08006";
        assertEquals(Reason.UNAVAILABLE, reason(this::createLink));
        assertTrue(log.stream().noneMatch(line -> line.contains("audit")));
    }

    @Test
    void aDownloadIsConsumedAndAuditedInOneTransactionThenSentAfterTheCommit() throws IOException {
        String token = createLink();
        log.clear();
        var delivery = service.download(transactions, who, correlation, Optional.of(copyId), token);
        assertEquals(List.of("2:copy", "2:precheck", "commit 2", "open", "3:consume",
                "3:audit COPY_DOWNLOADED copy", "commit 3"), log, "intégrité vérifiée avant la consommation");
        var out = new ByteArrayOutputStream();
        delivery.writeTo(out);
        assertArrayEquals(CONTENT, out.toByteArray());
        assertEquals("open", log.getLast(), "le flux n'est ouvert qu'après la validation");
    }

    @Test
    void everyRefusalIsAUniform404AuditedInItsOwnTransaction() {
        String token = createLink();
        record Case(Optional<UUID> copy, String token, String target) {}
        var cases = List.of(
                new Case(Optional.of(copyId), null, "copy"),
                new Case(Optional.of(copyId), "", "copy"),
                new Case(Optional.of(copyId), token + "A", "copy"),
                new Case(Optional.of(copyId), token.substring(1) + "=", "copy"),
                new Case(Optional.of(copyId), DownloadTokens.issue().text(), "copy"),
                new Case(Optional.of(otherCopy), token, "otherCopy"),
                new Case(Optional.of(UUID.randomUUID()), token, "null"),
                new Case(Optional.empty(), token, "null"));
        for (var refused : cases) {
            log.clear();
            assertEquals(Reason.NOT_FOUND, reason(() -> service.download(transactions, who, correlation,
                    refused.copy(), refused.token())), refused.toString());
            assertTrue(log.contains(transactions.number + ":audit COPY_DOWNLOAD_REFUSED " + refused.target()), log.toString());
            assertTrue(log.getLast().startsWith("commit"));
            assertFalse(log.contains("open"), "rien n'est déchiffré pour un refus");
            assertTrue(log.stream().noneMatch(line -> line.endsWith(":consume")));
        }
    }

    @Test
    void whenTheDatabaseRefusesTheDownloadTheRefusalIsAuditedSeparately() {
        String token = createLink();
        store.consumeRefuses = true;
        log.clear();
        assertEquals(Reason.NOT_FOUND, reason(() -> service.download(transactions, who, correlation,
                Optional.of(copyId), token)));
        assertEquals(List.of("2:copy", "2:precheck", "commit 2", "open", "3:consume", "commit 3", "4:exists",
                "4:audit COPY_DOWNLOAD_REFUSED copy", "commit 4"), log);
    }

    @Test
    void anAlteredOrUnreadableCopyIsNeverConsumedNorSent() {
        String token = createLink();
        stored = "id,t\n1,99.99\n".getBytes(StandardCharsets.UTF_8);
        log.clear();
        assertEquals(Reason.UNAVAILABLE, reason(() -> service.download(transactions, who, correlation,
                Optional.of(copyId), token)));
        assertEquals(List.of("2:copy", "2:precheck", "commit 2", "open", "3:exists",
                "3:audit COPY_DOWNLOAD_REFUSED copy", "commit 3"), log, "refus audité dans sa propre transaction");

        stored = CONTENT.clone();
        unreadable = true;
        log.clear();
        assertEquals(Reason.UNAVAILABLE, reason(() -> service.download(transactions, who, correlation,
                Optional.of(copyId), token)));
        assertTrue(log.stream().noneMatch(line -> line.endsWith(":consume")));
        assertTrue(log.contains(transactions.number + ":audit COPY_DOWNLOAD_REFUSED copy"));
        assertTrue(log.stream().noneMatch(line -> line.contains("COPY_DOWNLOADED")));
    }

    @Test
    void storageNotConfiguredGives503WithoutConsuming() {
        var unconfigured = new CopyService(store, () -> {
            throw new DistributionException(Reason.UNAVAILABLE, "variable absente (test)");
        });
        String token = createLink();
        log.clear();
        assertEquals(Reason.UNAVAILABLE, reason(() -> unconfigured.download(transactions, who, correlation,
                Optional.of(copyId), token)));
        assertTrue(log.stream().noneMatch(line -> line.endsWith(":consume")));
    }

    @Test
    void aFileChangedBetweenTheTwoReadsBreaksTheSending() {
        String token = createLink();
        secondRead = "id,t\n1,00.00\n2,19.00\n".getBytes(StandardCharsets.UTF_8);
        var delivery = service.download(transactions, who, correlation, Optional.of(copyId), token);
        assertThrows(IOException.class, () -> delivery.writeTo(new ByteArrayOutputStream()));
    }
}
