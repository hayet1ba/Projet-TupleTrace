package tn.supcom.tupletrace.api;

import jakarta.servlet.*;
import jakarta.servlet.annotation.WebFilter;
import jakarta.servlet.http.*;
import tn.supcom.tupletrace.security.oauth.PublicClientRegistry;
import java.io.IOException;
import java.util.Arrays;
import java.util.Map;
import java.util.Set;

@WebFilter(urlPatterns = {"/api/auth/me", "/api/auth/logout", "/api/auth/factor/revoke", "/api/audit", "/api/datasets", "/api/datasets/*",
        "/api/iam/access/*", "/api/iam/admin/*", "/api/iam/recovery", "/api/recipients", "/api/recipients/*",
        "/api/distributions", "/api/distributions/*", "/api/copies", "/api/copies/*", "/api/organizations/*", "/api/investigations/*"})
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
        return allowsMethod(path, "GET") || allowsMethod(path, "POST");
    }

    static boolean allowsMethod(String path, String method) {
        if (OrganizationScopeFilter.isOrganizationRead(method, path)
                || AccountAuthentication.isInvestigationRun(method, path)) return true;
        if (AccountAuthentication.datasetScope(method, path) != null || !DistributionAccess.options(method, path).isEmpty()) return true;
        return switch (path) {
            case "/api/auth/me", "/api/audit" -> "GET".equals(method);
            case "/api/auth/logout", "/api/auth/factor/revoke", "/api/iam/recovery",
                 "/api/iam/access/activate", "/api/iam/access/reset", "/api/iam/access/request-reset",
                 "/api/iam/admin/invite", "/api/iam/admin/grant", "/api/iam/admin/remove",
                 "/api/iam/admin/suspend", "/api/iam/admin/revoke" -> "POST".equals(method);
            default -> false;
        };
    }

    // An ambiguous singleton must never select the first value supplied by the client.
    static String singleHeader(HttpServletRequest req, String name) {
        var values = req.getHeaders(name);
        if (values == null || !values.hasMoreElements()) return null;
        String value = values.nextElement();
        return values.hasMoreElements() ? null : value;
    }

    static boolean responseHeaders(HttpServletRequest req, HttpServletResponse res) {
        String origin = singleHeader(req, "Origin");
        if (origin == null) return false;
        if (!res.getHeaders("Vary").contains("Origin")) res.addHeader("Vary", "Origin");
        if (!configuredClients().acceptsOrigin(origin)) return false;
        res.setHeader("Access-Control-Allow-Origin", origin);
        res.setHeader("Access-Control-Expose-Headers", RequestCorrelation.HEADER + ", Retry-After");
        return true;
    }

    @Override public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain)
            throws IOException, ServletException {
        var req = (HttpServletRequest) request;
        var res = (HttpServletResponse) response;
        String path = req.getRequestURI().substring(req.getContextPath().length());
        boolean allowed = resource(path) && responseHeaders(req, res);
        if (!"OPTIONS".equals(req.getMethod())) { chain.doFilter(req,res); return; }
        res.setHeader("Cache-Control","no-store");
        res.addHeader("Vary", "Access-Control-Request-Method");
        res.addHeader("Vary", "Access-Control-Request-Headers");
        String method = singleHeader(req, "Access-Control-Request-Method");
        var headers = req.getHeaders("Access-Control-Request-Headers");
        if (!allowed || method == null || !allowsMethod(path, method)
                || !allowedHeaders(path, method, headers)) {
            ProblemResponses.writeServlet(res, 403, RequestCorrelation.current(req));
            return;
        }
        res.setHeader("Access-Control-Allow-Methods", method);
        res.setHeader("Access-Control-Allow-Headers", isDownload(path, method)
                ? "Authorization, Content-Type, X-Download-Token" : "Authorization, Content-Type");
        res.setStatus(204);
    }

    static boolean allowedHeaders(String path, String method, java.util.Enumeration<String> headers) {
        while (headers != null && headers.hasMoreElements()) {
            if (!Arrays.stream(headers.nextElement().split(",", -1)).map(String::strip)
                    .allMatch(h -> allowsHeader(path, method, h))) return false;
        }
        return true;
    }

    static boolean allowsHeader(String path, String method, String header) {
        return "Authorization".equalsIgnoreCase(header) || "Content-Type".equalsIgnoreCase(header)
                || (isDownload(path, method) && "X-Download-Token".equalsIgnoreCase(header));
    }

    private static boolean isDownload(String path, String method) {
        return DistributionAccess.downloadRequest(method, path);
    }
}
