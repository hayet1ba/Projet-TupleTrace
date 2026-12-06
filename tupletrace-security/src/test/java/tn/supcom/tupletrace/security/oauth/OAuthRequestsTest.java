package tn.supcom.tupletrace.security.oauth;

import org.junit.jupiter.api.Test;
import java.util.*;
import static org.junit.jupiter.api.Assertions.*;
import static tn.supcom.tupletrace.security.oauth.OAuthError.*;

class OAuthRequestsTest {
    private static final String CLIENT = PublicClientRegistry.PWA_CLIENT_ID;
    private static final String URI = "https://pwa.example.invalid/oauth/callback";
    private static final String VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    private static final String CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    private final PublicClientRegistry clients = new PublicClientRegistry(Map.of(CLIENT, Set.of(URI)));

    private Map<String,List<String>> authorization() {
        return new HashMap<>(Map.of("client_id", List.of(CLIENT), "redirect_uri", List.of(URI),
                "response_type", List.of("code"), "state", List.of("opaque-test-value"),
                "code_challenge", List.of(CHALLENGE), "code_challenge_method", List.of("S256")));
    }

    private void rejected(OAuthError error, Runnable action) {
        var failure = assertThrows(OAuthError.Failure.class, action::run);
        assertEquals(error, failure.error());
        assertEquals(error.wireName(), failure.getMessage());
    }

    @Test void distributionScopesAreIssuedIndividually() {
        for (var scope : List.of("recipients:manage", "distributions:prepare",
                "distributions:validate", "copies:download")) {
            var p = authorization();
            p.put("scope", List.of(scope));
            assertEquals(scope, OAuthRequests.authorize(clients,p).scope());
            p.put("scope", List.of(scope + " profile"));
            rejected(INVALID_SCOPE, () -> OAuthRequests.authorize(clients,p));
        }
    }

    @Test void investigationScopeIsCanonicalAndStandalone() {
        var p = authorization();
        p.put("scope", List.of("investigations:run"));
        assertEquals("investigations:run", OAuthRequests.authorize(clients, p).scope());
        p.put("scope", List.of("investigations:run profile"));
        rejected(INVALID_SCOPE, () -> OAuthRequests.authorize(clients, p));
    }

    @Test void officialVectorAndBoundaries() {
        assertEquals(CHALLENGE, Pkce.challenge(VERIFIER));
        assertTrue(Pkce.matches(VERIFIER, CHALLENGE));
        assertFalse(Pkce.matches("a".repeat(43), CHALLENGE));
        for (String v : List.of("~._-".repeat(32), "A".repeat(43)))
            assertTrue(Pkce.matches(v, Pkce.challenge(v)));
        for (String v : List.of("x".repeat(42), "x".repeat(129), VERIFIER + "+", VERIFIER + "é", VERIFIER + "\n")) {
            rejected(INVALID_REQUEST, () -> Pkce.challenge(v));
            assertFalse(Pkce.matches(v, CHALLENGE));
        }
        assertFalse(Pkce.matches(null, CHALLENGE));
    }

    @Test void rejectsNonCanonicalChallengesAndDowngrade() {
        var p = authorization();
        for (String c : List.of(CHALLENGE + "=", CHALLENGE.substring(1), CHALLENGE.substring(0,42) + "N", "+" + CHALLENGE.substring(1))) {
            p.put("code_challenge", List.of(c));
            rejected(INVALID_REQUEST, () -> OAuthRequests.authorize(clients, p));
        }
        p.put("code_challenge", List.of(CHALLENGE));
        for (String m : List.of("plain", "s256", "unknown")) {
            p.put("code_challenge_method", List.of(m));
            rejected(INVALID_REQUEST, () -> OAuthRequests.authorize(clients, p));
        }
    }

    @Test void requiresExactlyOneOfEachRequiredParameter() {
        for (String key : authorization().keySet()) {
            var p = authorization();
            var v = p.remove(key).getFirst();
            rejected(INVALID_REQUEST, () -> OAuthRequests.authorize(clients, p));
            p.put(key, List.of(v,v));
            rejected(INVALID_REQUEST, () -> OAuthRequests.authorize(clients, p));
            p.put(key, List.of(""));
            rejected(INVALID_REQUEST, () -> OAuthRequests.authorize(clients, p));
        }
    }

    @Test void permitsOnlyRegisteredClientAndExactCallback() {
        var p = authorization();
        for (String uri : List.of(URI + "/", URI + "?next=https://other.invalid", URI + "#frag",
                URI.replace("/oauth/", "/%6fauth/"), URI.replace("pwa.", "other."))) {
            p.put("redirect_uri", List.of(uri));
            rejected(INVALID_REQUEST, () -> OAuthRequests.authorize(clients, p));
        }
        p.put("redirect_uri",List.of(URI));
        p.put("client_id", List.of("unknown"));
        rejected(INVALID_REQUEST, () -> OAuthRequests.authorize(clients, p));
        for (String uri : List.of("/callback", "http://local.invalid/cb", URI + "*", URI + "#fragment"))
            assertThrows(IllegalArgumentException.class, () -> new PublicClientRegistry(Map.of(CLIENT,Set.of(uri))));
    }

    @Test void stateAcceptsExactlyPrintableAsciiUpTo512Characters() {
        var p = authorization();
        String printable = java.util.stream.IntStream.rangeClosed(32,126)
                .collect(StringBuilder::new, StringBuilder::appendCodePoint, StringBuilder::append).toString();
        for (String state : List.of(" ", printable, "~".repeat(512))) {
            p.put("state",List.of(state));
            assertEquals(state,OAuthRequests.authorize(clients,p).state());
            assertEquals(state,OAuthRequests.responseState(p));
        }
        for (String state : List.of("", "x".repeat(513), "\0", "\r", "\n", "\t", "\u007f", "é", "😀")) {
            p.put("state",List.of(state));
            rejected(INVALID_REQUEST, () -> OAuthRequests.authorize(clients,p));
            assertNull(OAuthRequests.responseState(p));
        }
        p.put("state",List.of("one","two"));
        assertNull(OAuthRequests.responseState(p));
    }

    @Test void registeredClientAndCallbackRespectStorageBounds() {
        String id = "a".repeat(128);
        String prefix = "https://pwa.invalid/";
        String callback = prefix + "a".repeat(2048-prefix.length());
        var registry = new PublicClientRegistry(Map.of(id,Set.of(callback)));
        var p = authorization();
        p.put("client_id",List.of(id));
        p.put("redirect_uri",List.of(callback));
        assertEquals(callback,OAuthRequests.authorize(registry,p).redirectUri());
        assertThrows(IllegalArgumentException.class, () -> new PublicClientRegistry(Map.of(id+"a",Set.of(callback))));
        for (String invalid : List.of(callback+"a", prefix+"é",prefix+"a b",prefix+"a\nb")) {
            assertThrows(IllegalArgumentException.class, () -> new PublicClientRegistry(Map.of(id,Set.of(invalid))));
        }
    }

    @Test void enforcesResponseTypeScopeAndState() {
        var p = authorization();
        p.put("roles", List.of("ADMINISTRATEUR"));
        p.put("scope", List.of("profile"));
        var accepted = OAuthRequests.authorize(clients,p);
        assertEquals("opaque-test-value", accepted.state());
        assertEquals("profile", accepted.scope());
        assertFalse(accepted.toString().contains(accepted.state()));
        for (String scope : List.of("datasets:read","datasets:import")) {
            p.put("scope",List.of(scope));
            assertEquals(scope,OAuthRequests.authorize(clients,p).scope());
            assertFalse(OAuthScopes.profile(scope));
            assertFalse(OAuthScopes.revokeFactor(scope));
        }
        p.put("scope", List.of("admin"));
        rejected(INVALID_SCOPE, () -> OAuthRequests.authorize(clients,p));
        p.remove("scope");
        p.put("state", List.of("x".repeat(513)));
        rejected(INVALID_REQUEST, () -> OAuthRequests.authorize(clients,p));
        p.put("response_type", List.of("token"));
        rejected(UNSUPPORTED_RESPONSE_TYPE, () -> OAuthRequests.authorize(clients,p));
    }

    @Test void validatesAndCanonicalizesOnlyRequestedScopes() {
        var p = authorization();
        for (String scope : List.of("mfa:revoke profile","profile mfa:revoke")) {
            p.put("scope",List.of(scope));
            assertEquals("mfa:revoke profile",OAuthRequests.authorize(clients,p).scope());
        }
        for (String invalid : List.of("profile profile","ADMINISTRATEUR","profile  mfa:revoke"," profile")) {
            p.put("scope",List.of(invalid));
            rejected(INVALID_SCOPE, () -> OAuthRequests.authorize(clients,p));
        }
    }

    @Test void validatesExchangeWithoutIssuingAnything() {
        var p = new HashMap<>(Map.of("client_id", List.of(CLIENT), "redirect_uri", List.of(URI),
                "grant_type", List.of("authorization_code"), "code", List.of("synthetic-code"), "code_verifier", List.of(VERIFIER)));
        var request = OAuthRequests.exchange(clients,p);
        assertEquals(VERIFIER, request.verifier());
        assertFalse(request.toString().contains(VERIFIER));
        assertFalse(request.toString().contains(request.code()));
        for (String key : List.copyOf(p.keySet())) {
            var original = p.remove(key);
            rejected(INVALID_REQUEST, () -> OAuthRequests.exchange(clients,p));
            p.put(key,List.of(original.getFirst(),original.getFirst()));
            rejected(INVALID_REQUEST, () -> OAuthRequests.exchange(clients,p));
            p.put(key,original);
        }
        p.put("code_verifier", List.of("short"));
        rejected(INVALID_REQUEST, () -> OAuthRequests.exchange(clients,p));
        p.put("redirect_uri", List.of(URI + "/"));
        rejected(INVALID_GRANT, () -> OAuthRequests.exchange(clients,p));
        p.put("client_id", List.of("unknown"));
        rejected(INVALID_CLIENT, () -> OAuthRequests.exchange(clients,p));
        p.put("grant_type", List.of("password"));
        rejected(UNSUPPORTED_GRANT_TYPE, () -> OAuthRequests.exchange(clients,p));
    }
}
