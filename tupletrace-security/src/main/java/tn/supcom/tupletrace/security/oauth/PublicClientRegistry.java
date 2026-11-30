package tn.supcom.tupletrace.security.oauth;

import java.net.URI;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

/** Provision only from trusted server configuration, using complete literal HTTPS callbacks. */
public final class PublicClientRegistry {
    public static final String PWA_CLIENT_ID = "tupletrace-pwa";
    private final Map<String, Set<String>> callbacks;
    private final Set<String> origins;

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
        origins = callbacks.values().stream().flatMap(Set::stream).map(URI::create)
                .map(uri -> "https://" + uri.getHost().toLowerCase(java.util.Locale.ROOT) +
                        (uri.getPort() < 0 || uri.getPort() == 443 ? "" : ":" + uri.getPort()))
                .collect(Collectors.toUnmodifiableSet());
    }

    public boolean acceptsOrigin(String origin) { return origin != null && origins.contains(origin); }

    private static IllegalArgumentException invalid() {
        return new IllegalArgumentException("Invalid public client registration");
    }

    boolean known(String id) {
        return callbacks.containsKey(id);
    }

    public boolean accepts(String id, String redirect) {
        return callbacks.getOrDefault(id, Set.of()).contains(redirect);
    }
}
