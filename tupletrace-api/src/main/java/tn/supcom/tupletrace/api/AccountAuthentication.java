package tn.supcom.tupletrace.api;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.security.enterprise.AuthenticationStatus;
import jakarta.security.enterprise.authentication.mechanism.http.HttpAuthenticationMechanism;
import jakarta.security.enterprise.authentication.mechanism.http.HttpMessageContext;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import tn.supcom.tupletrace.security.AccessTokens;
import tn.supcom.tupletrace.security.oauth.OAuthScopes;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.sql.SQLException;

@ApplicationScoped
public class AccountAuthentication implements HttpAuthenticationMechanism {
    @jakarta.annotation.Resource(lookup="java:/jdbc/TupleTraceDS") javax.sql.DataSource database;
    @Inject AccessTokens tokens;
    @Inject AccountDirectory directory;

    @Override
    public AuthenticationStatus validateRequest(HttpServletRequest request, HttpServletResponse response,
                                                HttpMessageContext context) {
        response.setHeader(RequestCorrelation.HEADER, RequestCorrelation.current(request).toString());
        String path = request.getRequestURI().substring(request.getContextPath().length());
        if (context.isProtected() || path.startsWith("/api/auth/")) response.setHeader("Cache-Control", "no-store");
        if (!context.isProtected() && path.startsWith("/api/oauth/")) {
            response.setHeader("Cache-Control", "no-store");
            return context.doNothing(); // The public token endpoint handles OAuth client authentication errors.
        }
        if (OAuthCors.resource(path)) OAuthCors.responseHeaders(request, response);
        var headers = request.getHeaders("Authorization");
        if (!headers.hasMoreElements()) {
            return context.isProtected() ? unauthorized(response) : context.doNothing();
        }
        String header = headers.nextElement();
        if (!request.isSecure() || headers.hasMoreElements() || header.length() > 8200) return unauthorized(response);
        try {
            if (header.regionMatches(true, 0, "Bearer ", 0, 7)) {
                AccessTokens.Identity token;
                try {
                    token = tokens.verify(header.substring(7));
                } catch (IllegalArgumentException invalidToken) {
                    return unauthorized(response);
                }
                if (token.oauthScope() == null && !LoginResource.legacyEnabled(System.getenv("TT_PROFILE"),
                        request.getRemoteAddr(), request.getLocalAddr())) return unauthorized(response);
                if (token.organization() == null) return unauthorized(response);
                var member = directory.active(token.subject());
                if (member == null || !member.organization().equals(token.organization())) return unauthorized(response);
                var proof = token.proof();
                if (proof == null && (member.privileged() || member.factor() != null)) return unauthorized(response);
                if (proof != null && (!member.confirmed() || !proof.factor().equals(member.factor()))) return unauthorized(response);
                if (proof != null && proof.recovered() && (member.privileged()
                        || !java.util.Set.of("/api/auth/me","/api/auth/logout").contains(path))) return unauthorized(response);
                // The method-bound REST filter checks the requested organization before authorizing this read.
                if (!OrganizationScopeFilter.isOrganizationRead(request.getMethod(), path)) {
                    boolean scopeAccepted = scopeAccepted(token, request, path);
                    if (!scopeAccepted || !AuthorizationService.allows(token, member, request.getMethod(),
                            path, java.time.Instant.now())) {
                        try (var db = database.getConnection()) {
                            AuditTrail.append(db,token,AuditTrail.Event.IAM_AUTHORIZATION_DENIED,null,RequestCorrelation.current(request));
                        }
                        if (!scopeAccepted) response.setHeader("WWW-Authenticate", "Bearer error=\"insufficient_scope\"");
                        securityProblem(response, 403);
                        return AuthenticationStatus.SEND_FAILURE;
                    }
                }
                request.setAttribute(AccessTokens.Identity.class.getName(), token);
                request.setAttribute(AccountDirectory.Membership.class.getName(), member);
                return context.notifyContainerAboutLogin(member.principal(), member.groups());
            }
            return unauthorized(response);
        } catch (IOException | GeneralSecurityException | SQLException unavailable) {
            securityProblem(response, HttpServletResponse.SC_SERVICE_UNAVAILABLE);
            return AuthenticationStatus.SEND_FAILURE;
        }
    }

    private static void securityProblem(HttpServletResponse response, int status) {
        try {
            var id = java.util.UUID.fromString(response.getHeader(RequestCorrelation.HEADER));
            ProblemResponses.writeServlet(response, status, id);
            // Commit the body before returning SEND_FAILURE to the container.
            response.flushBuffer();
        } catch (IOException unavailable) {
            // The client disconnected. Preserve the original security decision.
        }
    }

    static boolean datasetNamespace(String path) {
        return path.equals("/api/datasets") || path.startsWith("/api/datasets/") || path.startsWith("/api/datasets;");
    }

    static String datasetScope(String method, String path) {
        if ("GET".equals(method) && ("/api/datasets".equals(path) || DATASET_ITEM.matcher(path).matches())) {
            return "datasets:read";
        }
        if ("POST".equals(method) && "/api/datasets".equals(path)) return "datasets:import";
        if ("POST".equals(method) && path.endsWith("/protect")
                && DATASET_ITEM.matcher(path.substring(0, path.length() - "/protect".length())).matches()) {
            return "datasets:protect";
        }
        return null;
    }

    private static final java.util.regex.Pattern DATASET_ITEM = java.util.regex.Pattern.compile(
            "/api/datasets/[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}");

    static boolean scopeAccepted(AccessTokens.Identity token, HttpServletRequest request, String path) {
        return scopeAllows(token.oauthScope(), request.getMethod(), path)
                && (token.oauthScope() != null || legacyRouteAllows(request));
    }

    static boolean legacyRouteAllows(HttpServletRequest request) {
        // The container matches its canonical path, while OAuth requires the exact requested path.
        try {
            var pathInfo = request.getPathInfo();
            String path = request.getServletPath() + (pathInfo == null ? "" : pathInfo);
            return !DistributionAccess.namespace(path) && !investigationNamespace(path);
        } catch (IllegalArgumentException suspiciousPath) {
            return false;
        }
    }

    private static final String INVESTIGATIONS = "/api/investigations";
    private static final java.util.regex.Pattern INVESTIGATION_ITEM = java.util.regex.Pattern.compile(
            INVESTIGATIONS + "/[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}");

    private static boolean investigationNamespace(String path) {
        return INVESTIGATIONS.equals(path) || path.startsWith(INVESTIGATIONS + "/");
    }

    static boolean isInvestigationRun(String method, String path) {
        return "POST".equals(method) && INVESTIGATION_ITEM.matcher(path).matches();
    }

    static boolean scopeAllows(String scope, String method, String path) {
        if (investigationNamespace(path))
            return isInvestigationRun(method, path) && OAuthScopes.INVESTIGATIONS_RUN.equals(scope);
        if (OrganizationScopeFilter.isOrganizationRead(method, path)) return OAuthScopes.ORGANIZATIONS_READ.equals(scope);
        if (path.startsWith("/api/iam/admin/")) return method.equals("POST") && "iam:admin".equals(scope)
                && java.util.Set.of("invite","grant","remove","suspend","revoke").contains(path.substring("/api/iam/admin/".length()));
        if (path.equals("/api/iam/recovery")) return method.equals("POST") && "iam:recovery".equals(scope);
        if (datasetNamespace(path)) {
            String required = datasetScope(method, path);
            return required != null && required.equals(scope);
        }
        if (path.equals("/api/audit")) return "GET".equals(method) && "audit:read".equals(scope);
        if (DistributionAccess.namespace(path)) {
            var operation = DistributionAccess.forScope(scope);
            return operation != null && DistributionAccess.options(method, path).contains(operation);
        }
        if (scope == null) {
            return ("GET".equals(method) && ("/api/private".equals(path) || "/api/auth/me".equals(path)))
                    || ("POST".equals(method) && ("/api/auth/logout".equals(path) || "/api/auth/factor/revoke".equals(path)));
        }
        if (!OAuthScopes.canonical(scope)) return false;
        if ("POST".equals(method)) return "/api/auth/logout".equals(path) ||
                (OAuthScopes.revokeFactor(scope) && "/api/auth/factor/revoke".equals(path));
        return OAuthScopes.profile(scope) && "GET".equals(method) && "/api/auth/me".equals(path);
    }

    void auditAnonymousDenial(java.util.UUID correlation) throws SQLException {
        try (var db = database.getConnection()) {
            AuditTrail.write(db,null,null,AuditTrail.ProtocolEvent.IAM_ACCESS_REFUSED,null,correlation);
        }
    }

    private AuthenticationStatus unauthorized(HttpServletResponse response) {
        try {
            auditAnonymousDenial(java.util.UUID.fromString(response.getHeader(RequestCorrelation.HEADER)));
        } catch (SQLException unavailable) {
            securityProblem(response, HttpServletResponse.SC_SERVICE_UNAVAILABLE);
            return AuthenticationStatus.SEND_FAILURE;
        }
        response.setHeader("WWW-Authenticate", "Bearer realm=\"TupleTrace\"");
        securityProblem(response, 401);
        return AuthenticationStatus.SEND_FAILURE;
    }
}
