package dev.lanshi.aiops.interfaces.http;

import dev.lanshi.aiops.domain.error.ApiError;
import dev.lanshi.aiops.domain.error.ErrorCode;
import dev.lanshi.aiops.infrastructure.config.Settings;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.Map;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;
import tools.jackson.databind.json.JsonMapper;

/**
 * Assigns request ids, enforces the request size header limit and echoes
 * X-Request-ID on every response.
 */
@Component
public final class RequestIdFilter extends OncePerRequestFilter {

    private final Settings settings;
    private final JsonMapper mapper;

    public RequestIdFilter(Settings settings, JsonMapper mapper) {
        this.settings = settings;
        this.mapper = mapper;
    }

    @Override
    protected void doFilterInternal(
        HttpServletRequest request,
        HttpServletResponse response,
        FilterChain filterChain
    ) throws ServletException, IOException {
        var requestId = RequestIdResolver.resolve(
            request.getHeader(RequestIdResolver.HEADER)
        );
        request.setAttribute(RequestIdResolver.ATTRIBUTE, requestId);
        response.setHeader(RequestIdResolver.HEADER, requestId);
        var contentLength = request.getHeader("Content-Length");
        if (contentLength != null && !contentLength.isBlank()) {
            int declared;
            try {
                declared = Integer.parseInt(contentLength.trim());
            } catch (NumberFormatException exception) {
                declared = 0;
            }
            if (declared > settings.maxRequestBytes()) {
                var error = new ApiError(
                    ErrorCode.REQUEST_TOO_LARGE,
                    "Request body exceeds configured limit",
                    Map.of("max_bytes", settings.maxRequestBytes())
                );
                response.setStatus(error.statusCode());
                response.setContentType("application/json");
                response.setCharacterEncoding("UTF-8");
                mapper.writeValue(
                    response.getOutputStream(),
                    error.payload(requestId).toMap()
                );
                return;
            }
        }
        filterChain.doFilter(request, response);
    }
}
