package tn.supcom.tupletrace.api;

import jakarta.servlet.DispatcherType;
import jakarta.servlet.RequestDispatcher;
import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import java.io.IOException;

@WebServlet("/_internal/service-unavailable")
public final class ServiceUnavailableError extends HttpServlet {
    @Override
    protected void service(HttpServletRequest request, HttpServletResponse response) throws IOException {
        if (request.getDispatcherType() != DispatcherType.ERROR
                || !Integer.valueOf(HttpServletResponse.SC_SERVICE_UNAVAILABLE)
                    .equals(request.getAttribute(RequestDispatcher.ERROR_STATUS_CODE))) {
            response.setStatus(HttpServletResponse.SC_NOT_FOUND);
            return;
        }
        ProblemResponses.writeServlet(response, HttpServletResponse.SC_SERVICE_UNAVAILABLE,
                RequestCorrelation.current(request));
    }
}
