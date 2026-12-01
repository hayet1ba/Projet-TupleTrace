package tn.supcom.tupletrace.api;

import tn.supcom.tupletrace.security.oauth.OAuthSecret;

/** Trusted recipient-only transport. Never put the credential in logs, redirects or an administrator response. */
public interface IamDelivery {
    default boolean available() { return true; }

    void deliver(String recipient,String purpose,OAuthSecret secret);
}
