package tn.supcom.tupletrace.api;

import jakarta.annotation.Priority;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.ws.rs.Priorities;
import jakarta.ws.rs.container.ContainerRequestContext;
import jakarta.ws.rs.container.ContainerRequestFilter;
import jakarta.ws.rs.core.Context;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.ext.Provider;
import tn.supcom.tupletrace.security.AccessTokens;

import java.time.Instant;
import java.util.regex.Pattern;

@Provider
@OrganizationBound
@Priority(Priorities.AUTHORIZATION)
public class OrganizationScopeFilter implements ContainerRequestFilter {
    private static final Pattern ORGANIZATION_ITEM = Pattern.compile(
            "/api/organizations/[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}");

    @Context HttpServletRequest request;

    static boolean isOrganizationRead(String method, String path) {
        return "GET".equals(method) && ORGANIZATION_ITEM.matcher(path).matches();
    }

    @Override
    public void filter(ContainerRequestContext context) {
        var member = (AccountDirectory.Membership) request.getAttribute(AccountDirectory.Membership.class.getName());
        var token = (AccessTokens.Identity) request.getAttribute(AccessTokens.Identity.class.getName());
        var organization = context.getUriInfo().getPathParameters().getFirst("organization");
        var decision = decide(request, member, token, organization);
        if (decision == Decision.ALLOW) return;
        var response = Response.status(decision.status).header("Cache-Control", "no-store");
        if (decision == Decision.INSUFFICIENT_SCOPE) {
            response.header("WWW-Authenticate", "Bearer error=\"insufficient_scope\"");
        }
        context.abortWith(response.build());
    }

    static Decision decide(HttpServletRequest request, AccountDirectory.Membership member,
                           AccessTokens.Identity token, String organization) {
        if (member == null || token == null) return Decision.UNAUTHENTICATED;
        String path = request.getRequestURI().substring(request.getContextPath().length());
        if (!isOrganizationRead(request.getMethod(), path)
                || !member.organization().toString().equalsIgnoreCase(organization)) return Decision.NOT_FOUND;
        if (!AccountAuthentication.scopeAccepted(token, request, path)) return Decision.INSUFFICIENT_SCOPE;
        return AuthorizationService.allows(token, member, request.getMethod(), path, Instant.now())
                ? Decision.ALLOW : Decision.FORBIDDEN;
    }

    enum Decision {
        ALLOW(200), UNAUTHENTICATED(401), NOT_FOUND(404), INSUFFICIENT_SCOPE(403), FORBIDDEN(403);

        final int status;

        Decision(int status) {
            this.status = status;
        }
    }
}
