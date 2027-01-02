package tn.supcom.tupletrace.api;

import java.io.IOException;
import java.util.UUID;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.ws.rs.WebApplicationException;
import jakarta.ws.rs.container.*;
import jakarta.ws.rs.core.*;
import jakarta.ws.rs.ext.*;

@Provider
public class ProblemResponses implements ContainerResponseFilter, ExceptionMapper<Exception> {
    private static final String MEDIA_TYPE = "application/problem+json";
    private static final MediaType PROBLEM_JSON = new MediaType("application", "problem+json");
    private static final String CACHE_CONTROL = "Cache-Control";
    private static final String NO_STORE = "no-store";

    @Context HttpServletRequest request;

    @Override public Response toResponse(Exception failure) {
        if (failure instanceof WebApplicationException web) return web.getResponse();
        System.getLogger(ProblemResponses.class.getName()).log(System.Logger.Level.ERROR,
                "REST failure {0}, correlation {1}", failure.getClass().getName(), RequestCorrelation.current(request));
        return Response.serverError().build();
    }

    @Override public void filter(ContainerRequestContext context, ContainerResponseContext response) {
        int status = response.getStatus();
        if (status < 400 || status > 599) return;
        String id = RequestCorrelation.current(request).toString();
        String json = body(status, id);
        // The original representation and its validators no longer describe this body.
        for (String name : java.util.List.of("Content-Length", "Content-Encoding", "Content-Disposition",
                "Content-Language", "ETag", "Last-Modified", "Content-Digest")) {
            response.getHeaders().remove(name);
        }
        response.getHeaders().putSingle(CACHE_CONTROL, NO_STORE);
        response.getHeaders().putSingle(RequestCorrelation.HEADER, id);
        response.setEntity(json, new java.lang.annotation.Annotation[0], PROBLEM_JSON);
    }

    static void writeServlet(HttpServletResponse response, int status, UUID correlation) throws IOException {
        response.setStatus(status);
        response.setHeader(CACHE_CONTROL, NO_STORE);
        response.setHeader(RequestCorrelation.HEADER, correlation.toString());
        response.setContentType(MEDIA_TYPE);
        response.getWriter().write(body(status, correlation.toString()));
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
