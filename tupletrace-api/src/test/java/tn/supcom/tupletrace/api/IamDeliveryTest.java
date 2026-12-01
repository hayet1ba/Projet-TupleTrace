package tn.supcom.tupletrace.api;

import org.junit.jupiter.api.Test;
import tn.supcom.tupletrace.security.IamCredentials;
import tn.supcom.tupletrace.security.oauth.OAuthSecret;
import java.util.ArrayList;
import java.util.HexFormat;
import static org.junit.jupiter.api.Assertions.*;

class IamDeliveryTest {
    record Message(String recipient, String purpose, OAuthSecret secret) {}

    @Test void isolatedDeliveryKeepsInviteAndResetSeparateAndRedactsSecrets() {
        var mailbox = new ArrayList<Message>();
        IamDelivery delivery = (recipient, purpose, secret) -> mailbox.add(new Message(recipient,purpose,secret));
        var invite=OAuthSecret.generate();
        var reset=OAuthSecret.generate();
        delivery.deliver("fixture@example.invalid","invite",invite);
        delivery.deliver("fixture@example.invalid","reset",reset);
        assertEquals("invite",mailbox.getFirst().purpose());
        assertEquals("reset",mailbox.getLast().purpose());
        assertFalse(mailbox.toString().contains(invite.value()));
        assertFalse(mailbox.toString().contains(reset.value()));
        assertNotEquals(HexFormat.of().formatHex(IamCredentials.digest(invite.value())),
                HexFormat.of().formatHex(IamCredentials.digest(reset.value())));
    }
}
