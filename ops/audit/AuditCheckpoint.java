import tn.supcom.tupletrace.api.AuditChain;
import java.nio.file.*;
import java.security.*;
import java.security.spec.*;
import java.sql.*;
import java.time.Instant;
import java.util.*;

/** Operator CLI. Supply a dedicated reader connection and an independently retained previous receipt. */
public class AuditCheckpoint {
    static PublicKey publicKey(Path ring, String kid) throws Exception {
        return KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(Files.readAllBytes(ring.resolve(kid+".der"))));
    }

    public static void main(String[] args) {
        try { run(args); }
        catch (Exception failure) {
            System.err.println("Audit checkpoint verification or export failed");
            System.exit(1);
        }
    }

    static void run(String[] args) throws Exception {
        if (args.length != 6) throw new IllegalArgumentException();
        UUID journal = UUID.fromString(args[0]);
        Path ring = Path.of(args[1]);
        String kid = args[2];
        Instant now = Instant.now().truncatedTo(java.time.temporal.ChronoUnit.SECONDS);
        try (var db = DriverManager.getConnection(System.getenv("TT_AUDIT_JDBC_URL"),
                Objects.requireNonNull(System.getenv("TT_AUDIT_READER_USER")), System.getenv("TT_AUDIT_READER_PASSWORD"))) {
            db.setReadOnly(true);
            db.setTransactionIsolation(Connection.TRANSACTION_REPEATABLE_READ);
            db.setAutoCommit(false);
            export(args,db,now,journal,ring,kid);
            db.commit();
        }
    }

    static void export(String[] args, Connection db, Instant now, UUID journal, Path ring, String kid) throws Exception {
            var head = AuditChain.verify(db);
            var current = new AuditChain.Checkpoint(journal,head,now,kid);
            if (!args[4].equals("genesis")) {
                var fields = Files.readAllLines(Path.of(args[4]));
                if (fields.size()!=7 || !fields.getFirst().equals("TupleTrace-Audit-v1")
                        || !journal.toString().equals(fields.get(1))) throw new SignatureException();
                var prev = new AuditChain.Checkpoint(journal,new AuditChain.Head(Long.parseLong(fields.get(2)),fields.get(3)),
                        Instant.ofEpochSecond(Long.parseLong(fields.get(4))),fields.get(5));
                if (!prev.verify(Map.of(prev.kid(),publicKey(ring,prev.kid())),Base64.getDecoder().decode(fields.get(6)))
                        || now.isBefore(prev.time())) throw new SignatureException();
                if (prev.head().position()>0) {
                    try (var q=db.prepareStatement("SELECT encode(event_hash,'hex') FROM tt.audit_event WHERE sequence_no=?")) {
                        q.setLong(1,prev.head().position());
                        try(var r=q.executeQuery()) {
                            if(!r.next() || !prev.head().hash().equals(r.getString(1))) throw new SignatureException();
                        }
                    }
                }
                try(var q=db.prepareStatement("SELECT count(*) FROM (SELECT 1 FROM tt.audit_event WHERE sequence_no>? LIMIT 100) s")) {
                    q.setLong(1,prev.head().position());
                    try(var r=q.executeQuery()) {
                        r.next();
                        if(r.getInt(1)<100 && now.isBefore(prev.time().plusSeconds(3600))) return;
                    }
                }
            }
            var key=KeyFactory.getInstance("Ed25519").generatePrivate(new PKCS8EncodedKeySpec(Files.readAllBytes(Path.of(args[3]))));
            byte[] signature=current.sign(key);
            if(!current.verify(Map.of(kid,publicKey(ring,kid)),signature)) throw new SignatureException();
            Files.write(Path.of(args[5]),List.of("TupleTrace-Audit-v1",journal.toString(),Long.toString(head.position()),
                    head.hash(),Long.toString(now.getEpochSecond()),kid,Base64.getEncoder().encodeToString(signature)),
                    StandardOpenOption.CREATE_NEW);
    }
}
