package tn.supcom.tupletrace.security.oauth;

import org.junit.jupiter.api.Test;
import tn.supcom.tupletrace.security.PasswordAccounts;
import tn.supcom.tupletrace.security.TotpFactor;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class OAuthStoreTest {
    private final OAuthStore store = new OAuthStore(new PublicClientRegistry(
            Map.of("test", Set.of("https://test.invalid/callback"))));

    @Test void generatesCanonicalIndependentSecretsAndHashesTheWireRepresentation() throws Exception {
        var first = OAuthSecret.generate();
        var second = OAuthSecret.generate();
        assertNotEquals(first.value(), second.value());
        assertTrue(first.value().matches("[A-Za-z0-9_-]{43}"));
        assertArrayEquals(MessageDigest.getInstance("SHA-256").digest(first.value().getBytes(StandardCharsets.US_ASCII)),
                OAuthSecret.parse(first.value()).digest());
        assertFalse(Arrays.equals(first.digest(), second.digest()));
        assertFalse(new OAuthStore.Interaction(UUID.randomUUID(), first).toString().contains(first.value()));
        assertFalse(new OAuthStore.View("c","u","sensitive-state",null,"PENDING").toString().contains("sensitive-state"));
    }

    @Test void rejectsNonCanonicalWireSecretsWithoutEchoingThem() {
        for (String bad : List.of("", "x".repeat(44), "x".repeat(43), "a\rb", "=")) {
            var failure = assertThrows(OAuthError.Failure.class, () -> OAuthSecret.parse(bad));
            assertEquals("invalid_grant", failure.getMessage());
        }
        assertThrows(OAuthError.Failure.class, () -> OAuthSecret.parse(null));
    }

    @Test void persistenceCannotReceiveUnvalidatedAuthorizationOrExchangeRecords() {
        for (var method : OAuthStore.class.getDeclaredMethods()) {
            assertFalse(Arrays.asList(method.getParameterTypes()).contains(OAuthRequests.Authorization.class));
            assertFalse(Arrays.asList(method.getParameterTypes()).contains(OAuthRequests.Exchange.class));
        }
        var failure = assertThrows(OAuthError.Failure.class, () -> store.begin(null, Map.of(
                "client_id", List.of("test"), "redirect_uri", List.of("https://other.invalid/callback"))));
        assertEquals(OAuthError.INVALID_REQUEST, failure.error());
        assertThrows(OAuthError.Failure.class, () -> store.consume(null, Map.of()));
    }

    @Test void refusesUnverifiedPasswordOrIncompleteFactorBeforeStorage() throws Exception {
        var type = tn.supcom.tupletrace.security.VerifiedAccount.class;
        var constructor = type.getDeclaredConstructor(PasswordAccounts.Result.class, UUID.class, TotpFactor.Proof.class);
        assertTrue(java.lang.reflect.Modifier.isPrivate(constructor.getModifiers()));
        constructor.setAccessible(true);
        var user = UUID.randomUUID();
        for (var status : List.of(PasswordAccounts.Status.DENIED, PasswordAccounts.Status.RATE_LIMITED)) {
            var error = assertThrows(java.lang.reflect.InvocationTargetException.class, () -> constructor.newInstance(
                    new PasswordAccounts.Result(status,user),user,null));
            assertInstanceOf(IllegalArgumentException.class,error.getCause());
        }
        var error = assertThrows(java.lang.reflect.InvocationTargetException.class, () -> constructor.newInstance(
                new PasswordAccounts.Result(PasswordAccounts.Status.VERIFIED,user),user,new TotpFactor.Proof(null,null)));
        assertInstanceOf(IllegalArgumentException.class,error.getCause());
        assertThrows(OAuthError.Failure.class, () -> store.authenticate(null,null,null));
    }

    private static <T> T stub(Class<T> type, InvocationHandler handler) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type}, handler));
    }

    @Test void refusesExpiryBetweenProbeAndFinalDecisionWithoutSendingWireSecretsToJdbc() {
        var code = OAuthSecret.generate();
        var verifier = OAuthSecret.generate().value();
        var callback = "https://test.invalid/callback";
        var bindings = new HashMap<Integer,Object>();
        var executions = new ArrayList<Boolean>();
        var statement = stub(PreparedStatement.class, (p, method, args) -> switch (method.getName()) {
            case "setObject", "setBoolean" -> bindings.put((Integer) args[0], args[1]);
            case "executeQuery" -> {
                assertArrayEquals(code.digest(), (byte[]) bindings.get(1));
                assertEquals("test", bindings.get(2));
                assertEquals(callback, bindings.get(3));
                assertEquals(Pkce.challenge(verifier), bindings.get(4));
                boolean finish = (boolean) bindings.get(5);
                executions.add(finish);
                yield stub(ResultSet.class, (r, read, columns) -> switch (read.getName()) {
                    case "next" -> true;
                    case "getString" -> switch ((String) columns[0]) {
                        case "challenge" -> Pkce.challenge(verifier);
                        case "outcome" -> finish ? "EXPIRED" : "VALID";
                        default -> throw new AssertionError(columns[0]);
                    };
                    case "close" -> null;
                    default -> throw new AssertionError(read);
                });
            }
            case "close" -> null;
            default -> throw new AssertionError(method);
        });
        var db = stub(Connection.class, (p, method, args) -> switch (method.getName()) {
            case "getAutoCommit" -> false;
            case "prepareStatement" -> statement;
            default -> throw new AssertionError(method);
        });
        var request = Map.of("grant_type", List.of("authorization_code"), "client_id", List.of("test"),
                "redirect_uri", List.of(callback), "code", List.of(code.value()), "code_verifier", List.of(verifier));
        var error = assertThrows(OAuthError.Failure.class, () -> store.consume(db, request));
        assertEquals("invalid_grant", error.getMessage());
        assertEquals(List.of(false, true), executions);
    }
}
