import java.nio.file.*;
import java.security.*;
import java.sql.*;
import java.time.Instant;
import java.util.*;

/** CI only. All journal additions occur on one rollback-only fixture connection. */
public class AuditCheckpointChecks {
    private static void require(boolean value) {
        if (!value) throw new AssertionError("Checkpoint fixture failed");
    }

    static void rejected(String[] args, Connection db, Instant time, UUID journal, Path dir) throws Exception {
        try {
            AuditCheckpoint.export(args,db,time,journal,dir,args[2]);
            throw new AssertionError("Invalid checkpoint accepted");
        } catch (SignatureException expected) {
            require(Files.notExists(Path.of(args[5])));
        }
    }

    public static void main(String[] unused) throws Exception {
        Path dir = Files.createTempDirectory("tt-checkpoint-");
        try (var db = DriverManager.getConnection(System.getenv("TT_JDBC_URL"),"tt_migrator",System.getenv("TT_MIGRATION_PASSWORD"));
             var stmt = db.createStatement()) {
            db.setAutoCommit(false);
            try (var r=stmt.executeQuery("SELECT current_database()='tupletrace_test' AND current_user='tt_migrator'")) {
                require(r.next() && r.getBoolean(1));
            }
            try {
                for (String kid : List.of("first","second")) {
                    var key = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
                    Files.write(dir.resolve(kid+".der"),key.getPublic().getEncoded());
                    Files.write(dir.resolve(kid+".key"),key.getPrivate().getEncoded());
                }
                UUID journal=UUID.randomUUID();
                Instant now=Instant.ofEpochSecond(100000);
                var point=db.setSavepoint();
                stmt.execute("SELECT tt.append_audit_event(NULL,NULL,'CHECKPOINT_FIXTURE',gen_random_uuid(),NULL)");
                Path a=dir.resolve("receipt1"), b=dir.resolve("receipt2");
                String[] args={journal.toString(),dir.toString(),"first",dir.resolve("first.key").toString(),"genesis",a.toString()};
                AuditCheckpoint.export(args,db,now,journal,dir,args[2]);
                require(Files.readAllLines(a).size()==7);
                args[2]="second"; args[3]=dir.resolve("second.key").toString();
                args[4]=a.toString(); args[5]=b.toString();
                AuditCheckpoint.export(args,db,now,journal,dir,args[2]);
                require(Files.notExists(b));
                AuditCheckpoint.export(args,db,now.plusSeconds(3600),journal,dir,args[2]);
                var lines=Files.readAllLines(b);
                require(lines.get(5).equals("second"));
                args[4]=b.toString(); args[5]=dir.resolve("receipt3").toString();
                AuditCheckpoint.export(args,db,now.plusSeconds(3600),journal,dir,args[2]);
                lines.set(4,Long.toString(now.getEpochSecond()));
                Files.write(b,lines);
                rejected(args,db,now.plusSeconds(7200),journal,dir);
                db.rollback(point);
                args[4]=a.toString();
                rejected(args,db,now.plusSeconds(7200),journal,dir);
            } finally { db.rollback(); }
        } finally {
            try(var files=Files.list(dir)) { for(Path file:files.toList()) Files.delete(file); }
            Files.delete(dir);
        }
    }
}
