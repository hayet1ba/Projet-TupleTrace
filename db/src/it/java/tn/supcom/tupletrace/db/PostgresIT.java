package tn.supcom.tupletrace.db;

import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.junit.jupiter.api.io.TempDir;
import org.postgresql.ds.PGSimpleDataSource;
import tn.supcom.tupletrace.security.PasswordAccounts;
import tn.supcom.tupletrace.security.oauth.OAuthPersistenceChecks;

import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class PostgresIT {
    private final String url = required("TT_JDBC_URL");
    private final String migrationPassword = required("TT_MIGRATION_PASSWORD");
    private final String appPassword = required("TT_APP_PASSWORD");
    private Flyway flyway;
    private int initialMigrations;

    private static String required(String name) {
        var value = System.getenv(name);
        if (value == null || value.isBlank()) {
            throw new IllegalStateException("Variable requise : " + name);
        }
        return value;
    }

    private Connection migrator() throws SQLException {
        return DriverManager.getConnection(url, "tt_migrator", migrationPassword);
    }

    private Connection application() throws SQLException {
        return DriverManager.getConnection(url, "tt_app", appPassword);
    }

    private static void bind(PreparedStatement statement, Object... values) throws SQLException {
        for (int i = 0; i < values.length; i++) {
            statement.setObject(i + 1, values[i]);
        }
    }

    private static String scalar(Connection connection, String sql, Object... values) throws SQLException {
        try (var query = connection.prepareStatement(sql)) {
            bind(query, values);
            try (var rows = query.executeQuery()) {
                assertTrue(rows.next(), sql);
                return rows.getString(1);
            }
        }
    }

    private static void execute(Connection connection, String sql, Object... values) throws SQLException {
        try (var statement = connection.prepareStatement(sql)) {
            bind(statement, values);
            statement.execute();
        }
    }

    private static void expectSqlState(Connection connection, String state, String sql, Object... values) throws SQLException {
        var savepoint = connection.setSavepoint();
        var failure = assertThrows(SQLException.class, () -> execute(connection, sql, values));
        connection.rollback(savepoint);
        assertEquals(state, failure.getSQLState(), sql);
    }

    @BeforeAll
    void migrateDisposableDatabase() throws SQLException {
        try (var db = migrator()) {
            assertEquals("tupletrace_test", scalar(db, "SELECT current_database()"));
            assertEquals(17, db.getMetaData().getDatabaseMajorVersion());
            assertEquals("0", scalar(db, "SELECT count(*) FROM pg_tables WHERE schemaname = 'tt'"),
                    "Le test exige un schéma neuf et ne nettoie jamais une base existante.");
        }
        flyway = Flyway.configure().dataSource(url, "tt_migrator", migrationPassword)
                .defaultSchema("tt").createSchemas(false).cleanDisabled(true).load();
        initialMigrations = flyway.migrate().migrationsExecuted;
    }

    @Test
    void migratesEmptySchemaThenRevalidatesWithoutChanges() {
        var migrations = flyway.info().all();
        var versions = java.util.Arrays.stream(migrations).filter(m -> m.getVersion() != null)
                .map(m -> m.getVersion().getVersion()).collect(java.util.stream.Collectors.toSet());
        for (int i = 1; i <= 22; i++) assertTrue(versions.contains(Integer.toString(i)), "Missing V" + i);
        assertEquals(migrations.length, initialMigrations);
        for (var migration : migrations) assertTrue(migration.getState().isResolved() && migration.getState().isApplied());
        flyway.validate();
        assertEquals(0, flyway.migrate().migrationsExecuted);
        assertEquals(initialMigrations, flyway.info().applied().length);
    }

    @Test
    void policyChangesAreAtomicAuditedAndVisibleOnTheNextDecision() throws Exception {
        UUID org = UUID.randomUUID(), user = UUID.randomUUID(), change = UUID.randomUUID();
        UUID revoke = UUID.randomUUID();
        String decide = "SELECT tt.rbac_allowed(?,?,'datasets:read')";
        String policy = "SELECT tt.rbac_set_permission('ENQUETEUR','datasets:read',?,?)";
        try (var operator = migrator(); var runtime = application()) {
            execute(operator, "INSERT INTO tt.organization(id,name,status) VALUES (?,'RBAC test','ACTIVE')", org);
            execute(operator, "INSERT INTO tt.app_user(id,organization_id,email,status) VALUES (?,?,?,'ACTIVE')",
                    user, org, user + "@example.invalid");
            execute(operator, "INSERT INTO tt.role_assignment VALUES (?,?,'ENQUETEUR')", org, user);
            operator.setAutoCommit(false);
            runtime.setAutoCommit(false);
            try {
                assertEquals("f", scalar(runtime, decide, user, org));
                expectSqlState(runtime, "42501", policy, true, change);
                expectSqlState(runtime, "42501", "SELECT tt.append_audit_event(NULL,NULL,'RBAC_PERMISSION_GRANTED',?,?)", change,user);
                assertEquals("f", scalar(runtime, "SELECT has_function_privilege(current_user,"
                        + "'tt.consume_download_authorized(uuid,uuid,uuid,bytea,uuid)','EXECUTE')"));
                assertEquals("f", scalar(runtime, "SELECT has_function_privilege(current_user,"
                        + "'tt.iam_admin_authorized(uuid,uuid,uuid,timestamptz,text,uuid,text,text,bytea,uuid)','EXECUTE')"));
                expectSqlState(runtime, "42501", "UPDATE tt.rbac_role_permission SET enabled=true");
                execute(operator, policy, true, change);
                assertEquals("f", scalar(runtime, "SELECT EXISTS(SELECT FROM tt.rbac_permissions(?,?) p WHERE p='datasets:read')", user, org));
                operator.rollback();
                assertEquals("0", scalar(operator, "SELECT count(*) FROM tt.audit_event WHERE correlation_id=?", change));
                execute(operator, policy, true, change);
                operator.commit();
                assertEquals("t", scalar(runtime, decide, user, org));
                assertEquals("f", scalar(runtime, decide, user, UUID.randomUUID()));
                assertEquals("1", scalar(operator, "SELECT count(*) FROM tt.audit_event WHERE event_type='RBAC_PERMISSION_GRANTED' AND correlation_id=?", change));
                execute(operator, "SET LOCAL lock_timeout='500ms'");
                expectSqlState(operator, "55P03", policy, false, revoke);
                expectSqlState(operator, "55P03", "DELETE FROM tt.role_assignment WHERE user_id=?", user);
                expectSqlState(operator, "55P03", "UPDATE tt.app_user SET status='SUSPENDED' WHERE id=?", user);
                expectSqlState(operator, "55P03", "UPDATE tt.organization SET status='SUSPENDED' WHERE id=?", org);
                assertEquals("f", scalar(runtime, "SELECT tt.rbac_allowed(?,?,'unknown:read')", user, org));
                expectSqlState(operator, "23514", "INSERT INTO tt.role_assignment VALUES (?,?,'UNKNOWN')", org, user);
                operator.rollback();
                runtime.commit();
                execute(operator, policy, false, revoke);
                operator.commit();
                assertEquals("f", scalar(runtime, decide, user, org));
                execute(operator, "UPDATE tt.rbac_role_permission SET enabled=true WHERE role_name='ENQUETEUR' AND permission='datasets:read'");
                assertEquals("1", scalar(operator, "SELECT count(*) FROM tt.rbac_role_permission b JOIN tt.audit_event e"
                        + " ON e.target_id=b.id AND e.correlation_id<>? WHERE b.role_name='ENQUETEUR'"
                        + " AND b.permission='datasets:read' AND e.event_type='RBAC_PERMISSION_GRANTED'", change));
                operator.rollback();
                assertEquals("1", scalar(operator, "SELECT count(*) FROM tt.audit_event WHERE event_type='RBAC_PERMISSION_REVOKED' AND correlation_id=?", revoke));
            } finally {
                runtime.rollback();
                operator.rollback();
                execute(operator, policy, false, revoke);
                operator.commit();
            }
        }
    }

    @Test
    void storesOnlyCanonicalDistributionScopesViaTheApplicationRole() throws SQLException {
        var client = "distribution-test-" + UUID.randomUUID();
        var begin = "SELECT tt.oauth_begin(?,?,?,?,?,?,?)";
        try (var app = application()) {
            app.setAutoCommit(false);
            try (var reader = migrator()) {
                var fixtures = java.util.List.of("recipients:manage", "distributions:prepare",
                        "distributions:validate", "copies:download");
                var challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
                var callback = "https://test.invalid/callback";
                for (var scope : fixtures) {
                    var id = UUID.randomUUID();
                    execute(app, begin, id, new byte[32], client, callback, challenge, "test", scope);
                    assertEquals(scope, scalar(app, "SELECT scope FROM tt.oauth_view(?,?)",
                            id, new byte[32]));
                    assertEquals("0", scalar(reader, "SELECT count(*) FROM tt.oauth_interaction WHERE id=?", id));
                }
                for (var rejected : java.util.List.of("copies:write", "copies:download profile")) {
                    expectSqlState(app, "23514", begin, UUID.randomUUID(), new byte[32], client, callback,
                            challenge, "test", rejected);
                }
            } finally {
                app.rollback();
            }
        }
    }

    @Test
    void oauthPersistenceOnDisposablePostgres() throws Exception {
        try (var admin = migrator()) {
            new OAuthPersistenceChecks(this::application, admin).verify();
        }
    }

    @Test
    void oauthSessionRequiresItsOriginalAccountAndConfirmedFactor() throws SQLException {
        UUID org = UUID.randomUUID(), user = UUID.randomUUID(), other = UUID.randomUUID();
        UUID factor = UUID.randomUUID(), jti = UUID.randomUUID();
        var time = java.time.Instant.now().minusSeconds(1).truncatedTo(java.time.temporal.ChronoUnit.SECONDS);
        var proof = new tn.supcom.tupletrace.security.TotpFactor.Proof(factor,time);
        var strongAt = java.sql.Timestamp.from(time);
        var expiry = java.sql.Timestamp.from(time.plusSeconds(900));
        String check = "SELECT tt.iam_token_current(?,?,?,?,'profile',?,?,?)";
        try (var db = migrator()) {
            db.setAutoCommit(false);
            execute(db,"INSERT INTO tt.organization(id,name,status) VALUES (?,'Session MFA','ACTIVE')",org);
            for (UUID id : java.util.List.of(user,other)) {
                execute(db,"INSERT INTO tt.app_user(id,organization_id,email,status) VALUES (?,?,?,'ACTIVE')",
                        id,org,id+"@example.invalid");
            }
            execute(db,"INSERT INTO tt.totp_factor(user_id,factor_id,ciphertext) VALUES (?,?,?)",user,factor,new byte[48]);
            UUID code = OAuthSessionFixture.consumed(db,user,org,"profile",proof);
            assertEquals("t",scalar(db,"SELECT tt.oauth_attach(?,?,?)",code,jti,expiry));
            assertEquals("f",scalar(db,check,jti,user,org,expiry,factor,strongAt,false));
            execute(db,"UPDATE tt.totp_factor SET last_step=1 WHERE user_id=?",user);
            assertEquals("t",scalar(db,check,jti,user,org,expiry,factor,strongAt,false));
            assertEquals("f",scalar(db,check,jti,other,org,expiry,null,null,false));
            assertEquals("f",scalar(db,check,jti,user,UUID.randomUUID(),expiry,factor,strongAt,false));
            assertEquals("f",scalar(db,check,jti,user,org,expiry,UUID.randomUUID(),strongAt,false));
            assertEquals("f",scalar(db,check,jti,user,org,expiry,factor,java.sql.Timestamp.from(time.minusSeconds(1)),false));
            assertEquals("f",scalar(db,check,jti,user,org,expiry,factor,strongAt,true));
            execute(db,"DELETE FROM tt.totp_factor WHERE user_id=?",user);
            assertEquals("f",scalar(db,check,jti,user,org,expiry,factor,strongAt,false));
            db.rollback();
        }
    }

    @Test
    void concurrentActivationConsumesTicketOnce() throws Exception {
        byte[] digest=new byte[32];
        new java.security.SecureRandom().nextBytes(digest);
        UUID correlation=UUID.randomUUID();
        try(var db=migrator()) {
            UUID org=UUID.fromString(scalar(db,"INSERT INTO tt.organization(name,status) VALUES ('Concurrent IAM','ACTIVE') RETURNING id"));
            UUID user=UUID.fromString(scalar(db,"INSERT INTO tt.app_user(organization_id,email) VALUES (?,?) RETURNING id",org,UUID.randomUUID()+"@example.invalid"));
            execute(db,"INSERT INTO tt.iam_ticket VALUES (?,?,'invite',?,clock_timestamp()+interval '1 minute',NULL)",user,org,digest);
        }
        var barrier=new java.util.concurrent.CyclicBarrier(2);
        try(var workers=java.util.concurrent.Executors.newFixedThreadPool(2)) {
            java.util.concurrent.Callable<String> consume=()->{
                try(var db=application()) {
                    execute(db,"SET statement_timeout='5s'");
                    barrier.await(5,java.util.concurrent.TimeUnit.SECONDS);
                    return scalar(db,"SELECT tt.iam_redeem('invite',?,?,?,?)",digest,new byte[16],new byte[32],correlation);
                }
            };
            var first=workers.submit(consume);
            var second=workers.submit(consume);
            var actual=java.util.List.of(first.get(12,java.util.concurrent.TimeUnit.SECONDS),second.get(12,java.util.concurrent.TimeUnit.SECONDS));
            assertEquals(1,java.util.Collections.frequency(actual,"t"));
            assertEquals(1,java.util.Collections.frequency(actual,"f"));
        }
        try(var db=migrator()) {
            assertEquals("1",scalar(db,"SELECT count(*) FROM tt.audit_event WHERE correlation_id=? AND event_type='IAM_ACCOUNT_ACTIVATED'",correlation));
        }
    }

    @Test
    void iamLifecycleIsolationAndRollback() throws SQLException {
        try(var db=migrator()) {
            db.setAutoCommit(false);
            UUID org=UUID.fromString(scalar(db,"INSERT INTO tt.organization(name,status) VALUES ('IAM fixture','ACTIVE') RETURNING id"));
            UUID foreign=UUID.fromString(scalar(db,"INSERT INTO tt.organization(name,status) VALUES ('Other IAM fixture','ACTIVE') RETURNING id"));
            UUID admin=UUID.fromString(scalar(db,"INSERT INTO tt.app_user(organization_id,email,status) VALUES (?,?,'ACTIVE') RETURNING id",org,UUID.randomUUID()+"@example.invalid"));
            UUID victim=UUID.fromString(scalar(db,"INSERT INTO tt.app_user(organization_id,email,status) VALUES (?,?,'ACTIVE') RETURNING id",foreign,UUID.randomUUID()+"@example.invalid"));
            UUID factor=UUID.randomUUID(), correlation=UUID.randomUUID();
            execute(db,"INSERT INTO tt.role_assignment VALUES (?,?,'ADMINISTRATEUR')",org,admin);
            execute(db,"INSERT INTO tt.totp_factor(user_id,factor_id,ciphertext,last_step) VALUES (?,?,?,1)",admin,factor,new byte[48]);
            UUID ordinary=UUID.fromString(scalar(db,"INSERT INTO tt.app_user(organization_id,email,status) VALUES (?,?,'ACTIVE') RETURNING id",org,UUID.randomUUID()+"@example.invalid"));
            execute(db,"INSERT INTO tt.role_assignment VALUES (?,?,'DESTINATAIRE')",org,ordinary);
            String operation="SELECT tt.iam_admin(?,?,?,clock_timestamp()-interval '1 second',?,?,?, ?,?,?)";
            assertEquals("f",scalar(db,operation,admin,org,factor,"revoke",victim,null,null,null,correlation));
            assertEquals("f",scalar(db,operation,admin,org,factor,"grant",admin,null,"AUDITEUR",null,correlation));
            assertEquals("t",scalar(db,operation,admin,org,factor,"grant",ordinary,null,"ENQUETEUR",null,correlation));
            assertEquals("f",scalar(db,"SELECT tt.iam_session_current(?,clock_timestamp()-interval '1 minute')",ordinary));
            var removal = UUID.randomUUID();
            var beforeRemoval = db.setSavepoint();
            assertEquals("t", scalar(db, operation, admin, org, factor, "remove", ordinary, null, "ENQUETEUR", null, removal));
            String membership = "SELECT EXISTS(SELECT FROM tt.role_assignment WHERE user_id=? AND organization_id=? AND role_name='ENQUETEUR')";
            String removalAudit = "SELECT count(*) FROM tt.audit_event WHERE event_type='IAM_ROLE_REMOVED' AND correlation_id=?";
            assertEquals("f", scalar(db, membership, ordinary, org));
            assertEquals("1", scalar(db, removalAudit, removal));
            db.rollback(beforeRemoval);
            assertEquals("t", scalar(db, membership, ordinary, org));
            assertEquals("0", scalar(db, removalAudit, removal));
            assertEquals("t",scalar(db,operation,admin,org,factor,"suspend",ordinary,null,null,null,correlation));
            assertEquals("f",scalar(db,"SELECT tt.iam_session_current(?,clock_timestamp())",ordinary));
            String address=UUID.randomUUID()+"@example.invalid";
            byte[] digest=new byte[32]; new java.security.SecureRandom().nextBytes(digest);
            assertEquals("t",scalar(db,operation,admin,org,factor,"invite",null,address,"DESTINATAIRE",digest,correlation));
            assertEquals("t",scalar(db,"SELECT tt.iam_ticket_ready('invite',?)",digest));
            var save=db.setSavepoint();
            execute(db,"UPDATE tt.iam_ticket SET expires_at=clock_timestamp() WHERE digest=?",digest);
            assertEquals("f",scalar(db,"SELECT tt.iam_redeem('invite',?,?,?,?)",digest,new byte[16],new byte[32],correlation));
            db.rollback(save);
            String redeem="SELECT tt.iam_redeem('invite',?,?,?,?)";
            assertEquals("t",scalar(db,redeem,digest,new byte[16],new byte[32],correlation));
            assertEquals("f",scalar(db,redeem,digest,new byte[16],new byte[32],correlation));
            assertEquals("f",scalar(db,"SELECT tt.iam_session_current(id,'2000-01-01') FROM tt.app_user WHERE email=?",address));
            db.rollback(save);
            assertEquals("t",scalar(db,"SELECT tt.iam_ticket_ready('invite',?)",digest));
            assertEquals("0",scalar(db,"SELECT count(*) FROM tt.audit_event WHERE correlation_id=? AND event_type='IAM_ACCOUNT_ACTIVATED'",correlation));
            UUID datasetCorrelation=UUID.randomUUID();
            expectSqlState(db,"23514","SELECT tt.append_audit_event(?,NULL,'DATASET_UNKNOWN',?,NULL)",org,datasetCorrelation);
            for(String kind : java.util.List.of("DATASET_PROTECTED","DATASET_PROTECTION_REFUSED"))
                execute(db,"SELECT tt.append_audit_event(?,NULL,?,?,NULL)",org,kind,datasetCorrelation);
            try(var q=db.prepareStatement("""
                    SELECT e.event_type,e.previous_hash,e.event_hash,
                           (SELECT prior.event_hash FROM tt.audit_event prior WHERE prior.sequence_no=e.sequence_no-1) AS prior_hash
                    FROM tt.audit_event e WHERE e.correlation_id=? ORDER BY e.sequence_no
                    """)) {
                q.setObject(1,datasetCorrelation);
                try(var r=q.executeQuery()) {
                    assertTrue(r.next()); assertArrayEquals(r.getBytes("prior_hash"),r.getBytes("previous_hash"));
                    assertEquals("DATASET_PROTECTED",r.getString("event_type"));
                    assertTrue(r.next()); assertArrayEquals(r.getBytes("prior_hash"),r.getBytes("previous_hash"));
                    assertEquals("DATASET_PROTECTION_REFUSED",r.getString("event_type")); assertFalse(r.next());
                }
            }
            db.rollback();
        }
    }

    @Test
    void passwordResetIsAtomicSingleUseAndConcurrent() throws Exception {
        UUID org,user,correlation=UUID.randomUUID();
        UUID staleInteraction=UUID.randomUUID(),issuedInteraction=UUID.randomUUID(),staleCode=UUID.randomUUID();
        byte[] staleBinding=new byte[32],issuedBinding=new byte[32],staleCodeHash=new byte[32];
        byte[] digest=new byte[32],expiredDigest=new byte[32],oldSalt=new byte[16],oldVerifier=new byte[32],newSalt=new byte[16],newVerifier=new byte[32];
        var random=new java.security.SecureRandom();
        for(byte[] value:java.util.List.of(staleBinding,issuedBinding,staleCodeHash,digest,expiredDigest,oldSalt,oldVerifier,newSalt,newVerifier)) random.nextBytes(value);
        try(var db=migrator()) {
            org=UUID.fromString(scalar(db,"INSERT INTO tt.organization(name,status) VALUES ('Reset fixture','ACTIVE') RETURNING id"));
            user=UUID.fromString(scalar(db,"INSERT INTO tt.app_user(organization_id,email,status) VALUES (?,?,'ACTIVE') RETURNING id",
                    org,UUID.randomUUID()+"@example.invalid"));
            execute(db,"INSERT INTO tt.password_credential(user_id,salt,verifier) VALUES (?,?,?)",user,oldSalt,oldVerifier);
            String interaction="""
                    INSERT INTO tt.oauth_interaction(id,browser_hash,client_id,redirect_uri,challenge,state,scope,phase,
                        created_at,expires_at,subject,organization_id,authenticated_at)
                    SELECT ?,?,'tupletrace-pwa','https://client.example.invalid/oauth/callback',repeat('A',43),?,
                           'profile',?,t,t+interval '5 minutes',?,?,t+interval '1 second'
                    FROM (SELECT clock_timestamp()-interval '1 minute' AS t) stamp
                    """;
            execute(db,interaction,staleInteraction,staleBinding,UUID.randomUUID().toString(),"AUTHENTICATED",user,org);
            execute(db,interaction,issuedInteraction,issuedBinding,UUID.randomUUID().toString(),"ISSUED",user,org);
            execute(db,"""
                    INSERT INTO tt.oauth_code(id,interaction_id,code_hash,issued_at,expires_at)
                    SELECT ?,?,?,t,t+interval '60 seconds' FROM (SELECT clock_timestamp() AS t) stamp
                    """,staleCode,issuedInteraction,staleCodeHash);
            execute(db,"INSERT INTO tt.iam_ticket(subject,org,purpose,digest,expires_at) VALUES (?,?,'reset',?,clock_timestamp()+interval '5 minutes')",
                    user,org,digest);
            execute(db,"INSERT INTO tt.iam_ticket(subject,org,purpose,digest,expires_at) VALUES (?,?,'reset',?,clock_timestamp()-interval '1 second')",
                    user,org,expiredDigest);
        }
        try(var db=application()) {
            assertEquals("f",scalar(db,"SELECT tt.iam_redeem('reset',?,?,?,?)",expiredDigest,newSalt,newVerifier,correlation));
        }
        try(var db=application()) {
            db.setAutoCommit(false);
            assertEquals("t",scalar(db,"SELECT tt.iam_redeem('reset',?,?,?,?)",digest,newSalt,newVerifier,correlation));
            db.rollback();
        }
        try(var db=migrator()) {
            assertEquals("1",scalar(db,"SELECT count(*) FROM tt.iam_ticket WHERE digest=?",digest));
            assertEquals("0",scalar(db,"SELECT count(*) FROM tt.audit_event WHERE correlation_id=? AND event_type='IAM_PASSWORD_RESET'",correlation));
            assertEquals("f",scalar(db,"SELECT sessions_revoked_at IS NOT NULL FROM tt.app_user WHERE id=?",user));
        }

        var barrier=new java.util.concurrent.CyclicBarrier(2);
        try(var workers=java.util.concurrent.Executors.newFixedThreadPool(2)) {
            java.util.concurrent.Callable<String> reset=()->{
                try(var db=application()) {
                    db.setAutoCommit(false);
                    execute(db,"SET LOCAL statement_timeout='5s'");
                    barrier.await(5,java.util.concurrent.TimeUnit.SECONDS);
                    String result=scalar(db,"SELECT tt.iam_redeem('reset',?,?,?,?)",digest,newSalt,newVerifier,correlation);
                    db.commit();
                    return result;
                }
            };
            var first=workers.submit(reset); var second=workers.submit(reset);
            var results=java.util.List.of(first.get(12,java.util.concurrent.TimeUnit.SECONDS),
                    second.get(12,java.util.concurrent.TimeUnit.SECONDS));
            assertEquals(1,java.util.Collections.frequency(results,"t"));
            assertEquals(1,java.util.Collections.frequency(results,"f"));
        }
        try(var db=migrator()) {
            assertEquals("0",scalar(db,"SELECT count(*) FROM tt.iam_ticket WHERE digest=?",digest));
            assertEquals("t",scalar(db,"SELECT sessions_revoked_at IS NOT NULL FROM tt.app_user WHERE id=?",user));
            assertEquals("1",scalar(db,"SELECT count(*) FROM tt.audit_event WHERE correlation_id=? AND event_type='IAM_PASSWORD_RESET'",correlation));
            assertEquals("1",scalar(db,"SELECT count(*) FROM tt.password_credential WHERE user_id=? AND salt=? AND verifier=?",user,newSalt,newVerifier));
            assertEquals("f",scalar(db,"SELECT tt.iam_session_current(?,clock_timestamp()-interval '1 minute')",user));
            assertEquals("f",scalar(db,"SELECT current_grant FROM tt.iam_code_evidence(?)",staleCode));
            assertEquals("f",scalar(db,"SELECT tt.oauth_issue(?,?,?)",staleInteraction,staleBinding,new byte[32]));
            assertEquals("0",scalar(db,"SELECT count(*) FROM tt.oauth_code WHERE interaction_id=?",staleInteraction));
        }
    }

    @Test
    void recoveryRotationAndConsumptionAreAtomicAndConcurrent() throws Exception {
        UUID org,user,factor=UUID.randomUUID(),correlation=UUID.randomUUID();
        byte[] oldDigest=new byte[32]; new java.security.SecureRandom().nextBytes(oldDigest);
        try(var db=migrator()) {
            org=UUID.fromString(scalar(db,"INSERT INTO tt.organization(name,status) VALUES ('Recovery fixture','ACTIVE') RETURNING id"));
            user=UUID.fromString(scalar(db,"INSERT INTO tt.app_user(organization_id,email,status) VALUES (?,?,'ACTIVE') RETURNING id",
                    org,UUID.randomUUID()+"@example.invalid"));
            execute(db,"INSERT INTO tt.role_assignment(organization_id,user_id,role_name) VALUES (?,?,'DESTINATAIRE')",org,user);
            execute(db,"INSERT INTO tt.totp_factor(user_id,factor_id,ciphertext,last_step) VALUES (?,?,?,1)",user,factor,new byte[48]);
            execute(db,"INSERT INTO tt.iam_ticket(subject,org,purpose,digest,expires_at,factor) VALUES (?,?,'recovery',?,clock_timestamp()+interval '90 days',?)",
                    user,org,oldDigest,factor);
        }
        byte[][] firstSet=recoveryDigests(),secondSet=recoveryDigests();
        byte[] expiredRecovery=new byte[32]; new java.security.SecureRandom().nextBytes(expiredRecovery);
        try(var db=migrator()) {
            execute(db,"INSERT INTO tt.iam_ticket(subject,org,purpose,digest,expires_at,factor) VALUES (?,?,'recovery',?,clock_timestamp()-interval '1 second',?)",
                    user,org,expiredRecovery,factor);
        }
        try(var db=application()) {
            assertEquals(null,scalar(db,"SELECT tt.iam_recover(?,?,?,?)",user,org,expiredRecovery,correlation));
        }
        try(var db=application()) {
            db.setAutoCommit(false);
            assertTrue(rotateRecovery(db,user,org,factor,firstSet,correlation));
            db.rollback();
        }
        try(var db=migrator()) {
            assertEquals("1",scalar(db,"SELECT count(*) FROM tt.iam_ticket WHERE digest=?",oldDigest));
            assertEquals("0",scalar(db,"SELECT count(*) FROM tt.audit_event WHERE correlation_id=? AND event_type='IAM_RECOVERY_RENEWED'",correlation));
        }
        try(var db=application()) {
            db.setAutoCommit(false);
            assertTrue(rotateRecovery(db,user,org,factor,firstSet,correlation));
            db.commit();
        }
        try(var db=migrator()) {
            assertEquals("0",scalar(db,"SELECT count(*) FROM tt.iam_ticket WHERE digest=?",oldDigest));
            assertEquals("8",scalar(db,"SELECT count(*) FROM tt.iam_ticket WHERE subject=? AND purpose='recovery'",user));
        }

        try(var db=application()) {
            db.setAutoCommit(false);
            assertNotNull(scalar(db,"SELECT tt.iam_recover(?,?,?,?)",user,org,firstSet[0],correlation));
            db.rollback();
        }
        try(var db=migrator()) { assertEquals("1",scalar(db,"SELECT count(*) FROM tt.iam_ticket WHERE digest=?",firstSet[0])); }

        var barrier=new java.util.concurrent.CyclicBarrier(2);
        try(var workers=java.util.concurrent.Executors.newFixedThreadPool(2)) {
            java.util.concurrent.Callable<String> consume=()->{
                try(var db=application()) {
                    db.setAutoCommit(false);
                    execute(db,"SET LOCAL statement_timeout='5s'");
                    barrier.await(5,java.util.concurrent.TimeUnit.SECONDS);
                    String result=scalar(db,"SELECT tt.iam_recover(?,?,?,?)",user,org,firstSet[0],correlation);
                    db.commit();
                    return result;
                }
            };
            var first=workers.submit(consume); var second=workers.submit(consume);
            var results=java.util.Arrays.asList(first.get(12,java.util.concurrent.TimeUnit.SECONDS),
                    second.get(12,java.util.concurrent.TimeUnit.SECONDS));
            assertEquals(1,results.stream().filter(java.util.Objects::nonNull).count());
            assertEquals(1,java.util.Collections.frequency(results,null));
        }
        try(var db=migrator()) {
            assertEquals("0",scalar(db,"SELECT count(*) FROM tt.iam_ticket WHERE digest=?",firstSet[0]));
            assertEquals("1",scalar(db,"SELECT count(*) FROM tt.audit_event WHERE correlation_id=? AND event_type='IAM_RECOVERY_CONSUMED'",correlation));
        }

        try(var db=application()) {
            db.setAutoCommit(false);
            assertTrue(rotateRecovery(db,user,org,factor,secondSet,correlation));
            db.rollback();
        }
        try(var db=migrator()) {
            assertEquals("7",scalar(db,"SELECT count(*) FROM tt.iam_ticket WHERE subject=? AND purpose='recovery'",user));
            assertEquals("0",scalar(db,"SELECT count(*) FROM tt.iam_ticket WHERE digest=?",secondSet[0]));
        }
    }

    private static byte[][] recoveryDigests() {
        var values=new byte[8][32]; var random=new java.security.SecureRandom();
        for(byte[] value:values) random.nextBytes(value);
        return values;
    }

    private static boolean rotateRecovery(Connection db,UUID user,UUID org,UUID factor,byte[][] digests,UUID correlation)
            throws SQLException {
        var array=db.createArrayOf("bytea",digests);
        try(var q=db.prepareStatement("SELECT tt.iam_recovery_rotate(?,?,?,clock_timestamp(),?,?)")) {
            q.setObject(1,user); q.setObject(2,org); q.setObject(3,factor); q.setArray(4,array); q.setObject(5,correlation);
            try(var r=q.executeQuery()) { assertTrue(r.next()); return r.getBoolean(1); }
        } finally { array.free(); }
    }

    @Test
    void roleAssignmentsRespectOrganizationAndAdministratorSeparation() throws SQLException {
        try (var db = migrator()) {
            db.setAutoCommit(false);
            var owner = scalar(db, "INSERT INTO tt.organization(name) VALUES ('A') RETURNING id");
            var other = scalar(db, "INSERT INTO tt.organization(name) VALUES ('B') RETURNING id");
            var user = scalar(db, "INSERT INTO tt.app_user(organization_id,email) VALUES (?::uuid, ?) RETURNING id",
                    owner, "test@example.invalid");
            String grant = "INSERT INTO tt.role_assignment(organization_id,user_id,role_name) VALUES (?::uuid,?::uuid,?)";
            expectSqlState(db, "23503", grant, other, user, "AUDITEUR");
            execute(db, grant, owner, user, "DESTINATAIRE");
            execute(db, grant, owner, user, "ENQUETEUR");
            expectSqlState(db, "23P01", grant, owner, user, "ADMINISTRATEUR");
            db.rollback();
        }
    }

    @Test
    void applicationHasOnlyRuntimePrivileges() throws SQLException {
        try (var db = application()) {
            db.setAutoCommit(false);
            assertEquals("tt_app", scalar(db, "SELECT current_user"));
            assertEquals("f",scalar(db,"SELECT has_table_privilege('tt_app','tt.iam_ticket','SELECT,INSERT,UPDATE,DELETE')"));
            for(String signature:new String[]{"tt.iam_admit_reset(inet)","tt.iam_ticket_ready(text,bytea)","tt.oauth_issue(uuid,bytea,bytea)",
                    "tt.iam_redeem(text,bytea,bytea,bytea,uuid)","tt.iam_recovery_rotate(uuid,uuid,uuid,timestamptz,bytea[],uuid)",
                    "tt.iam_recover(uuid,uuid,bytea,uuid)"}) {
                assertEquals("t",scalar(db,"SELECT has_function_privilege('tt_app',?,'EXECUTE')",signature),signature);
                assertEquals("f",scalar(db,"SELECT has_function_privilege('public',?,'EXECUTE')",signature),signature);
            }
            assertEquals("f",scalar(db,"SELECT has_function_privilege('tt_app','tt.iam_strong(uuid,uuid,uuid,timestamptz)','EXECUTE')"));
            for (String table : new String[]{"organization", "app_user", "role_assignment", "signing_key_version", "revoked_access_token"}) {
                scalar(db, "SELECT count(*) FROM tt." + table);
                expectSqlState(db, "42501", "DELETE FROM tt." + table);
                expectSqlState(db, "42501", "INSERT INTO tt." + table + " DEFAULT VALUES");
            }
            for (String sql : new String[]{
                    "UPDATE tt.role_assignment SET role_name='AUDITEUR'", "TRUNCATE tt.role_assignment",
                    "SELECT * FROM tt.totp_factor", "UPDATE tt.totp_factor SET last_step=NULL",
                    "DELETE FROM tt.totp_status", "INSERT INTO tt.totp_factor DEFAULT VALUES",
                    "SELECT * FROM tt.password_credential", "INSERT INTO tt.password_credential DEFAULT VALUES",
                    "UPDATE tt.password_credential SET verifier=salt", "DELETE FROM tt.login_failure",
                    "CREATE SCHEMA unexpected", "CREATE TABLE tt.unexpected(id int)",
                    "CREATE TABLE public.unexpected(id int)", "SET ROLE tt_migrator",
                    "SET ROLE tt_audit_reader", "UPDATE tt.organization SET status = 'ACTIVE'",
                    "SELECT tt.rotate_access_key(NULL,gen_random_uuid())",
                    "SELECT tt.revoke_access_key(gen_random_uuid())",
                    "UPDATE tt.signing_key_version SET status='REVOKED'",
                    "SELECT * FROM tt.flyway_schema_history", "DELETE FROM tt.flyway_schema_history",
                    "DELETE FROM tt.audit_event",
                    "SELECT * FROM tt.audit_event", "INSERT INTO tt.audit_event DEFAULT VALUES",
                    "UPDATE tt.audit_event SET event_type = 'OTHER'", "TRUNCATE tt.audit_event"}) {
                expectSqlState(db, "42501", sql);
            }
            db.rollback();
        }
    }

    @Test
    void passwordChecksUseDatabasePolicyAndAudit() throws Exception {
        var runtime = new PGSimpleDataSource();
        runtime.setURL(url);
        runtime.setUser("tt_app");
        runtime.setPassword(appPassword);
        try (var admin = migrator()) {
            PasswordScenario.verify(new PasswordAccounts(runtime), admin);
        }
    }

    @Test
    void accessKeyLifecycle(@TempDir Path store) throws Exception {
        try (var admin = migrator()) {
            AccessKeyScenario.check(url, appPassword, store, admin);
        }
    }

    @Test
    void platformHasAtMostOneActiveSigningKey() throws SQLException {
        try (var db = migrator()) {
            db.setAutoCommit(false);
            String insert = "INSERT INTO tt.signing_key_version(purpose,version,store_alias,status) " +
                    "VALUES ('ACCESS_TOKEN',?,?,'ACTIVE')";
            execute(db, insert, 1, "access-v1");
            expectSqlState(db, "23505", insert, 2, "access-v2");
            execute(db, "UPDATE tt.signing_key_version SET status='REVOKED' WHERE purpose='ACCESS_TOKEN'");
            execute(db, insert, 2, "access-v2");
            db.rollback();
        }
    }

    @Test
    void iamDefinersAndTicketPrivilegesAreRestricted() throws SQLException {
        try(var db=migrator()) {
            assertEquals("f",scalar(db,"SELECT has_table_privilege('tt_app','tt.iam_ticket','SELECT,INSERT,UPDATE,DELETE,TRUNCATE')"));
            assertEquals("f",scalar(db,"SELECT EXISTS(SELECT FROM information_schema.columns WHERE table_schema='tt' AND table_name='iam_ticket' AND column_name IN ('token','code','secret'))"));
            for(String signature:java.util.List.of(
                    "tt.iam_admit_reset(inet)","tt.iam_admit_redeem(inet)","tt.iam_ticket_ready(text,bytea)","tt.oauth_issue(uuid,bytea,bytea)",
                    "tt.iam_mark_recovery(uuid,bytea)","tt.iam_code_evidence(uuid)",
                    "tt.iam_token_current(uuid,uuid,uuid,timestamptz,text,uuid,timestamptz,boolean)",
                    "tt.iam_admin(uuid,uuid,uuid,timestamptz,text,uuid,text,text,bytea,uuid)",
                    "tt.iam_session_current(uuid,timestamptz)","tt.iam_reset_request(text,bytea,uuid)",
                    "tt.iam_redeem(text,bytea,bytea,bytea,uuid)",
                    "tt.iam_recovery_rotate(uuid,uuid,uuid,timestamptz,bytea[],uuid)","tt.iam_recover(uuid,uuid,bytea,uuid)")) {
                try(var q=db.prepareStatement("""
                        SELECT p.prosecdef, p.proconfig::text, pg_get_userbyid(p.proowner),
                               NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
                                          WHERE a.grantee=0 AND a.privilege_type='EXECUTE')
                        FROM pg_proc p WHERE p.oid=?::regprocedure
                        """)) {
                    q.setString(1,signature);
                    try(var r=q.executeQuery()) {
                        assertTrue(r.next(),signature);
                        assertTrue(r.getBoolean(1),signature+" SECURITY DEFINER");
                        assertEquals("t",scalar(db,"SELECT has_function_privilege('tt_app',?,'EXECUTE')",signature),signature+" tt_app execute");
                        assertTrue(r.getString(2).contains("search_path=pg_catalog, pg_temp"),signature+" search_path");
                        assertEquals("tt_migrator",r.getString(3),signature+" owner");
                        assertTrue(r.getBoolean(4),signature+" PUBLIC EXECUTE must be denied");
                        assertFalse(r.next());
                    }
                }
            }
        }
    }

    @Test
    void auditReaderCanReadAndJournalRejectsRewrites() throws SQLException {
        try (var db = migrator()) {
            db.setAutoCommit(false);
            assertEquals("t", scalar(db, "SELECT has_table_privilege('tt_audit_reader','tt.audit_event','SELECT')"));
            assertEquals("f", scalar(db, "SELECT has_table_privilege('tt_audit_reader','tt.audit_event','INSERT,UPDATE,DELETE,TRUNCATE')"));
            assertEquals("f", scalar(db, "SELECT has_function_privilege('tt_audit_reader',"
                    + "'tt.append_audit_event(uuid,uuid,text,uuid,uuid)','EXECUTE')"));
            expectSqlState(db, "55000", "UPDATE tt.audit_event SET target_id=NULL");
            expectSqlState(db, "55000", "DELETE FROM tt.audit_event");
            expectSqlState(db, "55000", "TRUNCATE tt.audit_event");
            db.rollback();
        }
    }

    @Test
    void auditPreservesTheActorsOrganizationAtTheTimeOfTheEvent() throws SQLException {
        try (var db = migrator()) {
            db.setAutoCommit(false);
            var original = scalar(db, "INSERT INTO tt.organization(name) VALUES ('A') RETURNING id");
            var other = scalar(db, "INSERT INTO tt.organization(name) VALUES ('B') RETURNING id");
            var actor = scalar(db, "INSERT INTO tt.app_user(organization_id,email) VALUES (?::uuid,'audit@example.invalid') RETURNING id", original);
            String append = "SELECT tt.append_audit_event(?::uuid,?::uuid,'IAM_LOGOUT',gen_random_uuid(),NULL)";
            expectSqlState(db, "23503", append, other, actor);
            execute(db, append, original, actor);
            execute(db, "UPDATE tt.app_user SET organization_id=?::uuid WHERE id=?::uuid", other, actor);
            expectSqlState(db, "23503", append, original, actor);
            assertEquals(original, scalar(db, "SELECT organization_id FROM tt.audit_event WHERE actor_id=?::uuid", actor));
            db.rollback();
        }
    }

    @Test
    void distributionVocabularyAppendsThroughTheExistingAuditFunction() throws SQLException {
        var known = java.util.List.of("DISTRIBUTION_PREPARED", "DISTRIBUTION_VALIDATED", "DISTRIBUTION_FAILED",
                "DISTRIBUTION_REVOKED", "RECIPIENT_REGISTERED", "RECIPIENT_REVOKED", "DOWNLOAD_LINK_CREATED",
                "COPY_DOWNLOADED", "COPY_DOWNLOAD_REFUSED", "REGISTRY_CORRECTION",
                "DOWNLOAD_SUCCEEDED", "DOWNLOAD_FAILED");
        UUID correlation = UUID.randomUUID();
        UUID organization, actor;
        try (var db = migrator()) {
            organization = UUID.fromString(scalar(db, "INSERT INTO tt.organization(name) VALUES ('V15 fixture') RETURNING id"));
            actor = UUID.fromString(scalar(db, """
                    INSERT INTO tt.app_user(organization_id,email) VALUES (?,?) RETURNING id
                    """, organization, UUID.randomUUID() + "@example.invalid"));
        }
        UUID target = UUID.randomUUID();
        String append = "SELECT tt.append_audit_event(?,?,?,?,?)";
        try (var db = application()) {
            db.setAutoCommit(false);
            for (var kind : known) execute(db, append, organization, actor, kind, correlation, target);
            for (var kind : java.util.List.of("DISTRIBUTION_UNKNOWN", "RECIPIENT_UNKNOWN", "DOWNLOAD_UNKNOWN",
                    "COPY_UNKNOWN", "REGISTRY_UNKNOWN", "DATASET_UNKNOWN", "COPY_DOWNLOADED\n")) {
                expectSqlState(db, "23514", append, organization, actor, kind, correlation, target);
            }
            expectSqlState(db, "23503", append, organization, UUID.randomUUID(), known.getFirst(), correlation, target);
            db.commit();
        }
        try (var db = migrator(); var query = db.prepareStatement("""
                SELECT e.event_type, e.organization_id, e.actor_id, e.target_id, e.previous_hash,
                       coalesce((SELECT p.event_hash FROM tt.audit_event p
                                 WHERE p.sequence_no < e.sequence_no ORDER BY p.sequence_no DESC LIMIT 1),
                                decode(repeat('00',32),'hex')) AS predecessor
                FROM tt.audit_event e WHERE e.correlation_id=? ORDER BY e.sequence_no
                """)) {
            query.setObject(1, correlation);
            try (var rows = query.executeQuery()) {
                for (var kind : known) {
                    assertTrue(rows.next());
                    assertEquals(kind, rows.getString("event_type"));
                    assertEquals(organization, rows.getObject("organization_id", UUID.class));
                    assertEquals(actor, rows.getObject("actor_id", UUID.class));
                    assertEquals(target, rows.getObject("target_id", UUID.class));
                    assertArrayEquals(rows.getBytes("predecessor"), rows.getBytes("previous_hash"));
                }
                assertFalse(rows.next());
            }
        }
    }

    @Test
    void runtimeAppendsTwoLinkedAuditEvents() throws SQLException {
        UUID correlation = UUID.randomUUID();
        try (var db = application();
             var append = db.prepareStatement("SELECT tt.append_audit_event(NULL,NULL,?, ?,NULL)")) {
            db.setAutoCommit(false);
            for (String event : new String[]{"STARTED", "COMPLETED"}) {
                append.setString(1, event);
                append.setObject(2, correlation);
                append.execute();
            }
            db.commit();
        }
        try (var db = migrator(); var read = db.prepareStatement(
                "SELECT previous_hash,event_hash FROM tt.audit_event WHERE correlation_id=? ORDER BY sequence_no")) {
            read.setObject(1, correlation);
            try (var rows = read.executeQuery()) {
                assertTrue(rows.next());
                try (var predecessor = db.prepareStatement("SELECT coalesce((SELECT event_hash FROM tt.audit_event "
                        + "WHERE sequence_no<(SELECT min(sequence_no) FROM tt.audit_event WHERE correlation_id=?) "
                        + "ORDER BY sequence_no DESC LIMIT 1),decode(repeat('00',32),'hex'))")) {
                    predecessor.setObject(1,correlation);
                    try (var prior = predecessor.executeQuery()) {
                        assertTrue(prior.next());
                        assertArrayEquals(prior.getBytes(1),rows.getBytes("previous_hash"));
                    }
                }
                byte[] firstHash = rows.getBytes("event_hash");
                assertTrue(rows.next());
                assertArrayEquals(firstHash, rows.getBytes("previous_hash"));
                assertFalse(java.util.Arrays.equals(firstHash, rows.getBytes("event_hash")));
                assertFalse(rows.next());
            }
        }
    }
}
