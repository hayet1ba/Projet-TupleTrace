package tn.supcom.tupletrace.api;

import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletRequestWrapper;

import java.util.UUID;

/** Server-owned request attribute, shared across servlet dispatches. */
public final class RequestCorrelation {
    public static final String HEADER = "X-Correlation-ID";
    private static final String ATTRIBUTE = RequestCorrelation.class.getName();

    private RequestCorrelation() {}

    /** Pass the returned UUID explicitly to services that outlive the request. */
    public static UUID current(ServletRequest request) {
        while (request instanceof ServletRequestWrapper wrapper) {
            request = wrapper.getRequest();
        }
        synchronized (request) {
            UUID id = (UUID) request.getAttribute(ATTRIBUTE);
            if (id == null) {
                id = UUID.randomUUID();
                request.setAttribute(ATTRIBUTE, id);
            }
            return id;
        }
    }
}
