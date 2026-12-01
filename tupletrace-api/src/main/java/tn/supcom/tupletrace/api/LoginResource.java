package tn.supcom.tupletrace.api;

import jakarta.annotation.Resource;
import jakarta.annotation.security.DenyAll;
import jakarta.annotation.security.PermitAll;
import jakarta.ejb.Stateless;
import jakarta.ejb.TransactionAttribute;
import jakarta.ejb.TransactionAttributeType;
import jakarta.inject.Inject;
import jakarta.json.Json;
import jakarta.json.JsonException;
import jakarta.json.stream.JsonParser;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.ws.rs.*;
import jakarta.ws.rs.core.Context;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import tn.supcom.tupletrace.security.AccessTokens;
import tn.supcom.tupletrace.security.VerifiedAccount;

import javax.sql.DataSource;
import java.io.*;
import java.net.InetAddress;
import java.security.GeneralSecurityException;
import java.sql.SQLException;
import java.util.*;

@Path("/auth/login")
@Stateless
@DenyAll
@TransactionAttribute(TransactionAttributeType.NOT_SUPPORTED)
public class LoginResource {
    @Inject AccessTokens tokens;
    @Inject AccountDirectory directory;
    @Resource(lookup = "java:/jdbc/TupleTraceDS") DataSource database;

    @POST
    @PermitAll
    @Consumes(MediaType.APPLICATION_JSON)
    @Produces(MediaType.APPLICATION_JSON)
    public Response login(InputStream body, @Context HttpServletRequest request) throws IOException {
        if (!legacyEnabled(System.getenv("TT_PROFILE"), request.getRemoteAddr(), request.getLocalAddr()))
            return response(404).build();
        byte[] bytes = body.readNBytes(8193);
        char[] password = null;
        try {
            if (bytes.length > 8192) return response(413).build();
            Map<String, String> fields = credentials(bytes);
            if (fields == null) return response(400).build();
            password = fields.remove("password").toCharArray();
            if (fields.getOrDefault("otp", "").length()==43) return response(403).build();
            var started=java.time.Instant.now();
            var account = VerifiedAccount.verify(database, directory::loginMembership, fields.get("email"), password,
                    fields.get("otp"), InetAddress.getByName(request.getRemoteAddr()), RequestCorrelation.current(request));
            if (account.proof()!=null && account.proof().recovered()) return response(403).build();
            String token = tokens.issue(account.subject(), account.organization(), account.proof());
            try (var db = database.getConnection()) {
                db.setAutoCommit(false);
                try {
                    try(var q=db.prepareStatement("SELECT tt.iam_session_current(?,?)")) {
                        q.setObject(1,account.subject());
                        q.setTimestamp(2,java.sql.Timestamp.from(started));
                        try(var r=q.executeQuery()) {
                            if(!r.next() || !r.getBoolean(1)) { db.rollback(); return response(401).build(); }
                        }
                    }
                    var id = RequestCorrelation.current(request);
                    AuditTrail.write(db, account.organization(), account.subject(), AuditTrail.ProtocolEvent.AUTHENTICATION_SUCCEEDED,null,id);
                    db.commit();
                } catch (SQLException failure) { db.rollback(); throw failure; }
            }
            return response(200).entity(Map.of("access_token", token, "token_type", "Bearer")).build();
        } catch (VerifiedAccount.Refusal refusal) {
            try (var db = database.getConnection()) {
                var event = refusal.status() == 202 ? AuditTrail.ProtocolEvent.MFA_REQUIRED :
                        refusal.factorRejected() ? AuditTrail.ProtocolEvent.MFA_REFUSED : AuditTrail.ProtocolEvent.AUTHENTICATION_REFUSED;
                AuditTrail.write(db,null,null,event,null,RequestCorrelation.current(request));
            } catch (SQLException unavailable) { return response(503).build(); }
            if (refusal.status() == 202) return response(202).entity(Map.of("next", "totp")).build();
            return response(refusal.status()).build();
        } catch (SQLException | IOException | GeneralSecurityException | IllegalStateException unavailable) {
            return response(503).build();
        } finally {
            Arrays.fill(bytes, (byte) 0);
            if (password != null) Arrays.fill(password, '\0');
        }
    }

    static boolean legacyEnabled(String profile, String peer, String local) throws IOException {
        return "isolated-development".equals(profile) && InetAddress.getByName(peer).isLoopbackAddress()
                && InetAddress.getByName(local).isLoopbackAddress();
    }

    private static Response.ResponseBuilder response(int status) {
        return Response.status(status).header("Cache-Control", "no-store");
    }

    private static Map<String, String> credentials(byte[] bytes) {
        var fields = new HashMap<String, String>();
        try (var parser = Json.createParser(new ByteArrayInputStream(bytes))) {
            if (parser.next() != JsonParser.Event.START_OBJECT) return null;
            for (var event = parser.next(); event != JsonParser.Event.END_OBJECT; event = parser.next()) {
                if (event != JsonParser.Event.KEY_NAME) return null;
                String name = parser.getString();
                if (!(name.equals("email") || name.equals("password") || name.equals("otp")) || parser.next() != JsonParser.Event.VALUE_STRING
                        || fields.putIfAbsent(name, parser.getString()) != null) return null;
            }
            return fields.keySet().containsAll(Set.of("email", "password")) && !parser.hasNext() ? fields : null;
        } catch (JsonException | NoSuchElementException invalid) {
            return null;
        }
    }
}
