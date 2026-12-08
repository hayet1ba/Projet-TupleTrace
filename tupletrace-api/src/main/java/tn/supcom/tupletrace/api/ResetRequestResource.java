package tn.supcom.tupletrace.api;

import jakarta.annotation.security.DeclareRoles;
import jakarta.annotation.security.DenyAll;
import jakarta.annotation.security.PermitAll;
import jakarta.annotation.security.RunAs;
import jakarta.ejb.Stateless;
import jakarta.ejb.TransactionManagement;
import jakarta.ejb.TransactionManagementType;
import jakarta.inject.Inject;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.Context;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;

import java.io.InputStream;
import java.util.Set;

/** Public admission endpoint and sole holder of the internal reset dispatch role. */
@Path("/iam/access/request-reset")
@Stateless
@DenyAll
@DeclareRoles(ResetDelivery.INVOKER_ROLE)
@RunAs(ResetDelivery.INVOKER_ROLE)
@TransactionManagement(TransactionManagementType.BEAN)
@Consumes(MediaType.APPLICATION_JSON)
@Produces(MediaType.APPLICATION_JSON)
public class ResetRequestResource {
    @Inject OAuthTransactions transactions;
    @Inject ResetDelivery delivery;

    @POST
    @PermitAll
    public Response request(@Context HttpServletRequest request, InputStream input) throws Exception {
        var correlation = RequestCorrelation.current(request);
        var data = IamResource.fields(request, input, Set.of("email"));
        if (data == null) return IamResource.status(400);
        String address;
        try {
            address = IamResource.mail(data);
        } catch (IllegalArgumentException invalid) {
            return IamResource.status(202);
        }
        boolean accepted = transactions.run(db -> {
            try (var query = db.prepareStatement("SELECT tt.iam_admit_reset(?::inet)")) {
                query.setString(1, request.getRemoteAddr().split("%", 2)[0]);
                try (var rows = query.executeQuery()) {
                    return rows.next() && rows.getBoolean(1);
                }
            }
        });
        if (accepted) delivery.request(address, correlation);
        return IamResource.status(202);
    }
}
