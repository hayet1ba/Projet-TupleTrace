package tn.supcom.tupletrace.api;

import jakarta.servlet.*;
import jakarta.servlet.annotation.WebFilter;
import jakarta.servlet.http.*;
import tn.supcom.tupletrace.security.oauth.PublicClientRegistry;
import java.io.IOException;
import java.util.Arrays;
import java.util.Map;
import java.util.Set;

@WebFilter(urlPatterns = {"/api/auth/me", "/api/auth/logout", "/api/auth/factor/revoke", "/api/audit", "/api/datasets"})
public class OAuthCors implements Filter {
    private static final class Config {
        private static final PublicClientRegistry CLIENTS = load();
        private static PublicClientRegistry load() {
            String callbacks = System.getenv("TT_OAUTH_CALLBACKS");
            return new PublicClientRegistry(callbacks == null || callbacks.isBlank() ? Map.of() :
                    Map.of(PublicClientRegistry.PWA_CLIENT_ID, Set.of(callbacks.strip().split("\\s+"))));
        }
    }

    static PublicClientRegistry configuredClients() { return Config.CLIENTS; }

    static boolean resource(String path) {
        return "/api/datasets".equals(path) || "/api/audit".equals(path) || "/api/auth/me".equals(path) || "/api/auth/logout".equals(path) || "/api/auth/factor/revoke".equals(path);
    }

    static boolean responseHeaders(HttpServletRequest req, HttpServletResponse res) {
        String origin = req.getHeader("Origin");
        if (origin == null) return false;
        res.setHeader("Vary", "Origin");
        if (!configuredClients().acceptsOrigin(origin)) return false;
        res.setHeader("Access-Control-Allow-Origin", origin);
        res.setHeader("Access-Control-Expose-Headers", RequestCorrelation.HEADER);
        return true;
    }

    @Override public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain)
            throws IOException, ServletException {
        var req = (HttpServletRequest) request;
        var res = (HttpServletResponse) response;
        boolean allowed = responseHeaders(req, res);
        if (!"OPTIONS".equals(req.getMethod())) { chain.doFilter(req,res); return; }
        res.setHeader("Cache-Control","no-store");
        res.addHeader("Vary", "Access-Control-Request-Method");
        res.addHeader("Vary", "Access-Control-Request-Headers");
        String method = Set.of("/api/auth/me","/api/audit").contains(req.getRequestURI().substring(req.getContextPath().length())) ? "GET" : "POST";
        String headers = req.getHeader("Access-Control-Request-Headers");
        if (!allowed || !method.equals(req.getHeader("Access-Control-Request-Method")) ||
                (headers != null && !Arrays.stream(headers.split(",")).map(String::strip)
                    .allMatch(h -> h.equalsIgnoreCase("Authorization") || h.equalsIgnoreCase("Content-Type")))) {
            res.setStatus(403);
            return;
        }
        res.setHeader("Access-Control-Allow-Methods", method);
        res.setHeader("Access-Control-Allow-Headers", "Authorization, Content-Type");
        res.setStatus(204);
    }
}
