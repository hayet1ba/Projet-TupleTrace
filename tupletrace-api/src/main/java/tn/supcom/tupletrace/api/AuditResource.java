package tn.supcom.tupletrace.api;

import jakarta.annotation.Resource;
import jakarta.annotation.security.*;
import jakarta.ejb.Stateless;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.ws.rs.*;
import jakarta.ws.rs.core.*;
import javax.sql.DataSource;
import tn.supcom.tupletrace.security.AccessTokens;
import java.util.*;

@Stateless
@DenyAll
@Path("/audit")
@Produces(MediaType.APPLICATION_JSON)
public class AuditResource {
    @Resource(lookup="java:/jdbc/TupleTraceDS") DataSource database;

    @GET @RolesAllowed("AUDITEUR")
    public Response page(@Context HttpServletRequest request, @DefaultValue("0") @QueryParam("after") long after,
                         @DefaultValue("50") @QueryParam("limit") int limit) throws Exception {
        var who = (AccessTokens.Identity) request.getAttribute(AccessTokens.Identity.class.getName());
        if (who == null || !"audit:read".equals(who.oauthScope())) throw new ForbiddenException();
        if (!Set.of("after","limit").containsAll(request.getParameterMap().keySet())
                || request.getParameterMap().values().stream().anyMatch(v -> v.length != 1)) throw new BadRequestException();
        if (after < 0 || limit < 1 || limit > 100) throw new BadRequestException();
        var events = new ArrayList<Map<String,Object>>();
        try (var db = database.getConnection(); var q = db.prepareStatement(
                "SELECT * FROM tt.audit_page(?,?,?,?) ORDER BY sequence_no")) {
            q.setObject(1,who.subject());
            q.setObject(2,who.organization());
            q.setLong(3,after);
            q.setInt(4,limit);
            try (var r = q.executeQuery()) {
                while (r.next()) {
                    var at = r.getTimestamp("occurred_at").toInstant();
                    UUID org = r.getObject("organization_id",UUID.class);
                    if (!who.organization().equals(org)) throw new InternalServerErrorException();
                    long seq = r.getLong("sequence_no");
                    String kind = r.getString("event_type");
                    UUID correlation = r.getObject("correlation_id",UUID.class);
                    byte[] hash = AuditChain.hash(r.getBytes("previous_hash"),seq,at,org,
                            r.getObject("actor_id",UUID.class),correlation,r.getObject("target_id",UUID.class),kind);
                    if (!Arrays.equals(hash,r.getBytes("event_hash"))) throw new InternalServerErrorException();
                    events.add(Map.of("position",seq,"occurredAt",at.toString(),"event",kind,"traceId",correlation.toString()));
                }
            }
        }
        return Response.ok(events).header("Cache-Control","no-store").build();
    }
}
