package tn.supcom.tupletrace.api;

import java.util.UUID;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.ws.rs.WebApplicationException;
import jakarta.ws.rs.container.*;
import jakarta.ws.rs.core.*;
import jakarta.ws.rs.ext.*;

@Provider
public class ProblemResponses implements ContainerResponseFilter, ExceptionMapper<Exception> {
    @Context HttpServletRequest request;

    @Override public Response toResponse(Exception failure) {
        return failure instanceof WebApplicationException web ? web.getResponse() : Response.serverError().build();
    }

    @Override public void filter(ContainerRequestContext context, ContainerResponseContext response) {
        int status = response.getStatus();
        if (status < 400 || status > 599) return;
        String id = RequestCorrelation.current(request).toString();
        String json = body(status, id);
        response.getHeaders().remove("Content-Length");
        response.getHeaders().putSingle("Cache-Control", "no-store");
        response.getHeaders().putSingle(RequestCorrelation.HEADER, id);
        response.setEntity(json, new java.lang.annotation.Annotation[0], MediaType.valueOf("application/problem+json"));
    }

    static String body(int status, String id) {
        var reason = Response.Status.fromStatusCode(status);
        String title = reason == null ? "Request failed" : reason.getReasonPhrase();
        // Only a standard HTTP reason, a status integer and a canonical server UUID enter this document.
        UUID trace = UUID.fromString(id);
        return "{\"type\":\"about:blank\",\"title\":\"" + title + "\",\"status\":" + status
                + ",\"instance\":\"urn:uuid:" + trace + "\",\"traceId\":\"" + trace + "\"}";
    }
}
