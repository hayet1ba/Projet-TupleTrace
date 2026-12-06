package tn.supcom.tupletrace.api;

import jakarta.annotation.Resource;
import jakarta.annotation.security.RolesAllowed;
import jakarta.ejb.*;
import jakarta.enterprise.inject.Instance;
import jakarta.inject.Inject;
import javax.sql.DataSource;
import java.util.UUID;
import tn.supcom.tupletrace.security.IamCredentials;
import tn.supcom.tupletrace.security.oauth.OAuthSecret;

@Stateless
@TransactionAttribute(TransactionAttributeType.NOT_SUPPORTED)
public class ResetDelivery {
    static final String INVOKER_ROLE = "IAM_RESET_DISPATCH";
    @Inject Instance<IamDelivery> delivery;
    @Resource(lookup="java:/jdbc/TupleTraceDS") DataSource database;

    @Asynchronous
    @RolesAllowed(INVOKER_ROLE)
    public void request(String mail,UUID correlation) {
        if (!delivery.isResolvable() || !delivery.get().available()) return;
        var secret=OAuthSecret.generate();
        try (var db=database.getConnection();var q=db.prepareStatement("SELECT tt.iam_reset_request(?,?,?)")) {
            q.setString(1,mail); q.setBytes(2,IamCredentials.digest(secret.value())); q.setObject(3,correlation);
            boolean send;
            try(var r=q.executeQuery()) { send=r.next() && r.getBoolean(1); }
            if(send) delivery.get().deliver(mail,"reset",secret);
        } catch(Exception unavailable) {
            System.getLogger(ResetDelivery.class.getName()).log(System.Logger.Level.ERROR,"IAM delivery unavailable");
        }
    }
}
