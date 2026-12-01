package tn.supcom.tupletrace.api;

import jakarta.annotation.Resource;
import jakarta.annotation.security.*;
import jakarta.ejb.*;
import jakarta.enterprise.inject.Instance;
import jakarta.inject.Inject;
import jakarta.json.*;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.ws.rs.*;
import jakarta.ws.rs.core.*;
import javax.sql.DataSource;
import java.io.*;
import java.sql.*;
import java.util.*;
import tn.supcom.tupletrace.security.*;
import tn.supcom.tupletrace.security.oauth.OAuthSecret;

@Path("/iam")
@Stateless
@DenyAll
@TransactionManagement(TransactionManagementType.BEAN)
@Consumes(MediaType.APPLICATION_JSON)
@Produces(MediaType.APPLICATION_JSON)
public class IamResource {
    @Inject OAuthTransactions transactions;
    @Inject Instance<IamDelivery> delivery;
    @Inject ResetDelivery resets;
    @Resource(lookup="java:/jdbc/TupleTraceDS") DataSource database;

    private static Response status(int code) { return Response.status(code).header("Cache-Control","no-store").build(); }

    private static JsonObject fields(HttpServletRequest req,InputStream input,Set<String> keys) throws IOException {
        if(req.getQueryString()!=null || !req.isSecure()) return null;
        byte[] bytes=input.readNBytes(8193);
        try(var reader=Json.createReader(new ByteArrayInputStream(bytes))) {
            if(bytes.length>8192) return null;
            var data=reader.readObject();
            return data.keySet().equals(keys) && data.values().stream().allMatch(v->v instanceof JsonString) ? data : null;
        } catch(JsonException invalid) { return null; }
        finally { Arrays.fill(bytes,(byte)0); }
    }

    private static String mail(JsonObject fields) {
        String value=fields.getString("email").strip().toLowerCase(Locale.ROOT);
        if(value.length()>254 || !value.matches("[a-z0-9._%+-]+@[a-z0-9-]+(?:[.][a-z0-9-]+)+"))
            throw new IllegalArgumentException("Invalid recipient");
        return value;
    }

    private static AccessTokens.Identity identity(HttpServletRequest req,String scope) {
        var who=(AccessTokens.Identity)req.getAttribute(AccessTokens.Identity.class.getName());
        return who!=null && scope.equals(who.oauthScope()) && who.proof()!=null && !who.proof().recovered() ? who : null;
    }

    @POST @Path("/access/{action}") @PermitAll
    public Response access(@PathParam("action") String action,@Context HttpServletRequest req,InputStream input) throws Exception {
        var id=RequestCorrelation.current(req);
        if(action.equals("request-reset")) {
            var data=fields(req,input,Set.of("email"));
            if(data==null) return status(400);
            String address;
            try { address=mail(data); } catch(IllegalArgumentException invalid) { return status(202); }
            boolean accepted=transactions.run(db->{
                try(var q=db.prepareStatement("SELECT tt.iam_admit_reset(?::inet)")) {
                    q.setString(1,req.getRemoteAddr().split("%",2)[0]);
                    try(var r=q.executeQuery()) { return r.next() && r.getBoolean(1); }
                }
            });
            if(accepted) resets.request(address,id);
            return status(202);
        }
        String purpose=switch(action) { case "activate" -> "invite"; case "reset" -> "reset"; default -> null; };
        if(purpose==null) return status(404);
        var data=fields(req,input,Set.of("token","password"));
        if(data==null) return status(400);
        boolean allowed=transactions.run(db->{
            try(var q=db.prepareStatement("SELECT tt.iam_admit_redeem(?::inet)")) {
                q.setString(1,req.getRemoteAddr().split("%",2)[0]);
                try(var r=q.executeQuery()) { return r.next() && r.getBoolean(1); }
            }
        });
        if(!allowed) return status(429);
        char[] password=data.getString("password").toCharArray();
        try {
            boolean ok=transactions.run(db->{
                boolean changed;
                try { changed=IamCredentials.redeem(db,purpose,data.getString("token"),password,id); }
                catch(IllegalArgumentException invalid) { changed=false; }
                if(!changed) AuditTrail.write(db,null,null,AuditTrail.ProtocolEvent.IAM_CREDENTIAL_REFUSED,null,id);
                return changed;
            });
            return status(ok?204:400);
        } finally { Arrays.fill(password,'\0'); }
    }

    @POST @Path("/admin/{action}") @RolesAllowed("ADMINISTRATEUR")
    public Response admin(@PathParam("action") String action,@Context HttpServletRequest req,InputStream input) throws Exception {
        var who=identity(req,"iam:admin");
        if(who==null) return status(403);
        Set<String> keys=switch(action) {
            case "invite" -> Set.of("email","role");
            case "grant","remove" -> Set.of("user","role");
            case "suspend","revoke" -> Set.of("user");
            default -> Set.of();
        };
        if(keys.isEmpty()) return status(404);
        var data=fields(req,input,keys);
        if(data==null) return status(400);
        boolean invite=action.equals("invite");
        if(invite && (!delivery.isResolvable() || !delivery.get().available())) return status(503);
        var secret=invite?OAuthSecret.generate():null;
        String recipient;
        UUID target;
        try {
            recipient=invite?mail(data):null;
            target=invite?null:UUID.fromString(data.getString("user"));
        } catch(IllegalArgumentException invalid) { return status(400); }
        UUID id=RequestCorrelation.current(req);
        boolean ok=transactions.run(db->{
            try(var q=db.prepareStatement("SELECT tt.iam_admin(?,?,?,?,?,?,?,?,?,?)")) {
                q.setObject(1,who.subject()); q.setObject(2,who.organization()); q.setObject(3,who.proof().factor());
                q.setTimestamp(4,Timestamp.from(who.proof().time())); q.setString(5,action); q.setObject(6,target);
                q.setString(7,recipient); q.setString(8,data.getString("role",null));
                q.setBytes(9,invite?IamCredentials.digest(secret.value()):null); q.setObject(10,id);
                try(var r=q.executeQuery()) {
                    boolean changed=r.next() && r.getBoolean(1);
                    if(!changed) AuditTrail.write(db,who.organization(),who.subject(),AuditTrail.ProtocolEvent.IAM_ADMIN_REFUSED,null,id);
                    return changed;
                }
            }
        });
        if(ok && invite) {
            try { delivery.get().deliver(recipient,"invite",secret); }
            catch(RuntimeException unavailable) { return status(503); }
        }
        return status(ok?204:403);
    }

    @POST @Path("/recovery") @RolesAllowed("AUTHENTICATED_ACCOUNT")
    public Response recovery(@Context HttpServletRequest req,InputStream input) throws Exception {
        var who=identity(req,"iam:recovery");
        if(who==null) return status(403);
        var data=fields(req,input,Set.of("otp"));
        if(data==null) return status(400);
        UUID id=RequestCorrelation.current(req);
        var proof=TotpFactor.verify(database,who.subject(),who.organization(),data.getString("otp"),id);
        if(proof==null || !proof.factor().equals(who.proof().factor())) return status(403);
        var codes=new ArrayList<String>();
        var digests=new byte[8][];
        for(int i=0;i<digests.length;i++) {
            String code=OAuthSecret.generate().value();
            digests[i]=IamCredentials.digest(code);
            codes.add(code);
        }
        boolean ok=transactions.run(db->{
            try(var q=db.prepareStatement("SELECT tt.iam_recovery_rotate(?,?,?,?,?,?)")) {
                q.setObject(1,who.subject()); q.setObject(2,who.organization()); q.setObject(3,proof.factor());
                q.setTimestamp(4,Timestamp.from(proof.time()));
                var array=db.createArrayOf("bytea",digests);
                try {
                    q.setArray(5,array); q.setObject(6,id);
                    try(var r=q.executeQuery()) {
                        boolean changed=r.next() && r.getBoolean(1);
                        if(!changed) AuditTrail.write(db,who.organization(),who.subject(),AuditTrail.ProtocolEvent.IAM_RECOVERY_REFUSED,null,id);
                        return changed;
                    }
                } finally { array.free(); }
            }
        });
        return ok?Response.ok(Map.of("codes",codes)).header("Cache-Control","no-store").build():status(403);
    }
}
