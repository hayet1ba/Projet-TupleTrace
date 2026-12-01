package tn.supcom.tupletrace.api;

import tn.supcom.tupletrace.security.AccessTokens;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.util.EnumSet;
import java.util.HashSet;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

/** JDBC integration scenarios invoked by AccountApiChecks on the disposable CI database. */
public final class AuditTransactionChecks {
    private AuditTransactionChecks() {}

    public static void run(Connection reader, AccessTokens.Identity identity) throws SQLException {
        String url = System.getenv("TT_JDBC_URL");
        UUID committed = UUID.randomUUID();
        UUID cancelled = UUID.randomUUID();
        UUID group = UUID.randomUUID();
        UUID retry = UUID.randomUUID();
        try (var app = DriverManager.getConnection(url, "tt_app", System.getenv("TT_APP_PASSWORD"))) {
            app.setAutoCommit(false);
            mutate(app, committed);
            for (var event : AuditTrail.Event.values()) {
                AuditTrail.append(app, identity, event, target(event, committed), group);
            }
            app.commit();
        }
        assertTrue(revoked(reader, committed));
        checkEvents(reader, identity, group, committed, EnumSet.allOf(AuditTrail.Event.class));

        // The fixture owner can inspect an uncommitted row without granting SELECT to tt_app.
        try (var writer = DriverManager.getConnection(url, "tt_migrator", System.getenv("TT_MIGRATION_PASSWORD"))) {
            writer.setAutoCommit(false);
            mutate(writer, cancelled);
            AuditTrail.append(writer, identity, AuditTrail.Event.ISSUANCE_SUCCEEDED, cancelled, retry);
            assertTrue(revoked(writer, cancelled));
            checkEvents(writer, identity, retry, cancelled, EnumSet.of(AuditTrail.Event.ISSUANCE_SUCCEEDED));
            writer.rollback();
        }
        assertFalse(revoked(reader, cancelled));
        checkEvents(reader, identity, retry, cancelled, EnumSet.noneOf(AuditTrail.Event.class));

        // Start only after rollback has released the chain lock.
        try (var app = DriverManager.getConnection(url, "tt_app", System.getenv("TT_APP_PASSWORD"))) {
            app.setAutoCommit(false);
            AuditTrail.append(app, identity, AuditTrail.Event.ISSUANCE_FAILED, cancelled, retry);
            app.commit();
        }
        try {
            assertTrue(AuditChain.verify(reader).position() > 0);
        } catch (java.security.GeneralSecurityException invalid) {
            throw new AssertionError("Invalid committed audit chain", invalid);
        }
        // Rollback-only tampering on a fixture guarded by database name and owner.
        try (var fixture = DriverManager.getConnection(url,"tt_migrator",System.getenv("TT_MIGRATION_PASSWORD"));
             var stmt = fixture.createStatement()) {
            fixture.setAutoCommit(false);
            try (var guard = stmt.executeQuery("SELECT current_database()='tupletrace_test' AND current_user='tt_migrator'")) {
                assertTrue(guard.next() && guard.getBoolean(1));
            }
            try {
                stmt.execute("ALTER TABLE tt.audit_event DISABLE TRIGGER audit_append_only");
                var point = fixture.setSavepoint();
                stmt.executeUpdate("UPDATE tt.audit_event SET event_type='FIXTURE_CHANGED' WHERE sequence_no=(SELECT min(sequence_no) FROM tt.audit_event)");
                assertThrows(java.security.SignatureException.class, () -> AuditChain.verify(fixture));
                fixture.rollback(point);
                stmt.executeUpdate("DELETE FROM tt.audit_event WHERE sequence_no=(SELECT min(sequence_no) FROM tt.audit_event)");
                assertThrows(java.security.SignatureException.class, () -> AuditChain.verify(fixture));
            } finally { fixture.rollback(); }
        }
        assertFalse(revoked(reader, cancelled));
        checkEvents(reader, identity, retry, cancelled, EnumSet.of(AuditTrail.Event.ISSUANCE_FAILED));
    }

    private static UUID target(AuditTrail.Event event, UUID resource) {
        return event == AuditTrail.Event.ACCESS_DENIED ? null : resource;
    }

    private static void mutate(Connection connection, UUID token) throws SQLException {
        try (var stmt = connection.prepareStatement("SELECT tt.logout_token(?, now() + interval '1 hour')")) {
            stmt.setObject(1, token);
            stmt.execute();
        }
    }

    private static boolean revoked(Connection connection, UUID token) throws SQLException {
        try (var stmt = connection.prepareStatement("SELECT 1 FROM tt.revoked_access_token WHERE token_id=?")) {
            stmt.setObject(1, token);
            try (var rows = stmt.executeQuery()) {
                return rows.next();
            }
        }
    }

    private static void checkEvents(Connection connection, AccessTokens.Identity identity, UUID correlation,
                                    UUID resource, EnumSet<AuditTrail.Event> expected) throws SQLException {
        try (var stmt = connection.prepareStatement("""
                SELECT e.sequence_no,e.event_type,e.actor_id,e.organization_id,e.target_id,e.previous_hash,
                       (SELECT p.event_hash FROM tt.audit_event p WHERE p.sequence_no < e.sequence_no
                        ORDER BY p.sequence_no DESC LIMIT 1) AS predecessor
                FROM tt.audit_event e WHERE e.correlation_id=?
                """)) {
            stmt.setObject(1, correlation);
            try (var rows = stmt.executeQuery()) {
                var seen = EnumSet.noneOf(AuditTrail.Event.class);
                var ids = new HashSet<Long>();
                while (rows.next()) {
                    var event = AuditTrail.Event.valueOf(rows.getString("event_type"));
                    assertTrue(seen.add(event));
                    assertTrue(ids.add(rows.getLong("sequence_no")));
                    assertEquals(identity.subject(), rows.getObject("actor_id", UUID.class));
                    assertEquals(identity.organization(), rows.getObject("organization_id", UUID.class));
                    assertEquals(target(event, resource), rows.getObject("target_id", UUID.class));
                    byte[] predecessor = rows.getBytes("predecessor");
                    assertArrayEquals(predecessor == null ? new byte[32] : predecessor, rows.getBytes("previous_hash"));
                }
                assertEquals(expected, seen);
            }
        }
    }
}
