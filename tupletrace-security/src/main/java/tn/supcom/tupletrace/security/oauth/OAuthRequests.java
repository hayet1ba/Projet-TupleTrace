package tn.supcom.tupletrace.security.oauth;

import java.util.List;
import java.util.Map;

import static tn.supcom.tupletrace.security.oauth.OAuthError.*;

/** Inputs are decoded once by the transport, preserving all occurrences of each parameter. */
public final class OAuthRequests {
    private OAuthRequests() {}

    public record Authorization(String clientId, String redirectUri, String challenge, String state, String scope) {
        @Override public String toString() { return "Authorization[redacted]"; }
    }

    public record Exchange(String clientId, String redirectUri, String code, String verifier) {
        @Override public String toString() { return "Exchange[redacted]"; }
    }

    public static Authorization authorize(PublicClientRegistry clients, Map<String, List<String>> params) {
        String client = required(params, "client_id", 128);
        String redirect = required(params, "redirect_uri", 2048);
        if (!clients.accepts(client, redirect)) throw INVALID_REQUEST.failure();
        if (!"code".equals(required(params, "response_type", 128))) throw UNSUPPORTED_RESPONSE_TYPE.failure();
        String challenge = required(params, "code_challenge", 43);
        if (!Pkce.validChallenge(challenge) || !"S256".equals(required(params, "code_challenge_method", 16)))
            throw INVALID_REQUEST.failure();
        String state = responseState(params);
        if (state == null) throw INVALID_REQUEST.failure();
        String scope = OAuthScopes.requested(parameter(params, "scope", 128));
        return new Authorization(client, redirect, challenge, state, scope);
    }

    public static Exchange exchange(PublicClientRegistry clients, Map<String, List<String>> params) {
        if (parameter(params, "client_secret", 512) != null) throw INVALID_CLIENT.failure();
        if (!"authorization_code".equals(required(params, "grant_type", 128))) throw UNSUPPORTED_GRANT_TYPE.failure();
        String client = required(params, "client_id", 128);
        if (!clients.known(client)) throw INVALID_CLIENT.failure();
        String redirect = required(params, "redirect_uri", 2048);
        if (!clients.accepts(client, redirect)) throw INVALID_GRANT.failure();
        String code = required(params, "code", 512);
        String verifier = required(params, "code_verifier", 128);
        if (!Pkce.validVerifier(verifier)) throw INVALID_REQUEST.failure();
        return new Exchange(client, redirect, code, verifier);
    }

    /** Only a single printable ASCII state may be persisted or returned with an error. */
    public static String responseState(Map<String, List<String>> params) {
        var values = params.get("state");
        if (values == null || values.size() != 1) return null;
        String state = values.getFirst();
        return state != null && !state.isEmpty() && printable(state, 512) ? state : null;
    }

    private static boolean printable(String value, int limit) {
        return value.length() <= limit && value.chars().allMatch(c -> c >= 0x20 && c <= 0x7e);
    }

    private static String required(Map<String, List<String>> params, String name, int limit) {
        String value = parameter(params, name, limit);
        if (value == null) throw INVALID_REQUEST.failure();
        return value;
    }

    private static String parameter(Map<String, List<String>> params, String name, int limit) {
        var values = params.get(name);
        if (values == null) return null;
        if (values.size() != 1 || values.getFirst() == null) throw INVALID_REQUEST.failure();
        String value = values.getFirst();
        if (value.isEmpty()) return null;
        if (!printable(value, limit))
            throw INVALID_REQUEST.failure();
        return value;
    }
}
