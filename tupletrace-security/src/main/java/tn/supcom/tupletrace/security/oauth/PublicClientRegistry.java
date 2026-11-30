package tn.supcom.tupletrace.security.oauth;

import java.net.URI;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

/** Provision only from trusted server configuration, using complete literal HTTPS callbacks. */
public final class PublicClientRegistry {
    public static final String PWA_CLIENT_ID = "tupletrace-pwa";
    private final Map<String, Set<String>> callbacks;

    public PublicClientRegistry(Map<String, Set<String>> registrations) {
        callbacks = registrations.entrySet().stream().collect(Collectors.toUnmodifiableMap(entry -> {
            if (!entry.getKey().matches("[A-Za-z0-9._~-]{1,128}")) throw invalid();
            return entry.getKey();
        }, entry -> {
            var uris = Set.copyOf(entry.getValue());
            if (uris.isEmpty()) throw invalid();
            for (String value : uris) {
                URI uri;
                try {
                    uri = URI.create(value);
                } catch (IllegalArgumentException malformed) {
                    throw invalid();
                }
                if (value.length() > 2048 || !value.equals(uri.toASCIIString()) || value.contains("*")
                        || !"https".equals(uri.getScheme()) || uri.getHost() == null
                        || uri.getRawUserInfo() != null || uri.getRawFragment() != null
                        || uri.getRawQuery() != null) throw invalid();
            }
            return uris;
        }));
    }

    private static IllegalArgumentException invalid() {
        return new IllegalArgumentException("Invalid public client registration");
    }

    boolean known(String id) {
        return callbacks.containsKey(id);
    }

    boolean accepts(String id, String redirect) {
        return callbacks.getOrDefault(id, Set.of()).contains(redirect);
    }
}
