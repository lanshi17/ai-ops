package dev.lanshi.aiops.interfaces.http;

import dev.lanshi.aiops.contracts.FieldViolation;
import dev.lanshi.aiops.contracts.ValidationException;
import dev.lanshi.aiops.domain.error.ApiError;
import dev.lanshi.aiops.domain.error.ErrorCode;
import jakarta.servlet.http.HttpServletRequest;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.web.method.annotation.MethodArgumentTypeMismatchException;
import org.springframework.web.servlet.resource.NoResourceFoundException;
import org.springframework.web.HttpRequestMethodNotSupportedException;
import tools.jackson.databind.exc.UnrecognizedPropertyException;

/**
 * Maps platform errors to the stable JSON error envelope.
 */
@RestControllerAdvice
public final class ApiExceptionHandler {

    private static final Logger LOG = LoggerFactory.getLogger(ApiExceptionHandler.class);

    @ExceptionHandler(ApiError.class)
    public ResponseEntity<Map<String, Object>> handleApiError(
        ApiError error,
        HttpServletRequest request
    ) {
        return response(error, RequestIdResolver.fromRequest(request));
    }

    @ExceptionHandler(ValidationException.class)
    public ResponseEntity<Map<String, Object>> handleValidation(
        ValidationException exception,
        HttpServletRequest request
    ) {
        var details = List.copyOf(exception.errors()).stream()
            .map(ApiExceptionHandler::violationToMap)
            .toList();
        var error = new ApiError(
            ErrorCode.VALIDATION_ERROR,
            "Request validation failed",
            Map.of("errors", details)
        );
        return response(error, RequestIdResolver.fromRequest(request));
    }

    @ExceptionHandler(NoResourceFoundException.class)
    public ResponseEntity<Map<String, Object>> handleNotFound(
        NoResourceFoundException exception,
        HttpServletRequest request
    ) {
        var error = new ApiError(ErrorCode.NOT_FOUND, "Not Found");
        return response(error, RequestIdResolver.fromRequest(request));
    }

    @ExceptionHandler(HttpMessageNotReadableException.class)
    public ResponseEntity<Map<String, Object>> handleUnreadableBody(
        HttpMessageNotReadableException exception,
        HttpServletRequest request
    ) {
        var cause = exception.getCause();
        while (cause != null) {
            if (cause instanceof ValidationException validation) {
                return handleValidation(validation, request);
            }
            if (cause instanceof UnrecognizedPropertyException unrecognized) {
                var property = unrecognized.getPropertyName();
                var error = new ValidationException(
                    property == null ? "body" : property,
                    "Extra inputs are not permitted",
                    "extra_forbidden"
                );
                return handleValidation(error, request);
            }
            cause = cause.getCause();
        }
        var error = new ValidationException(
            "body",
            "Invalid JSON body",
            "json_invalid"
        );
        return handleValidation(error, request);
    }

    @ExceptionHandler(MethodArgumentTypeMismatchException.class)
    public ResponseEntity<Map<String, Object>> handleTypeMismatch(
        MethodArgumentTypeMismatchException exception,
        HttpServletRequest request
    ) {
        var name = exception.getName();
        var type = name != null
            && (name.equals("limit") || name.equals("offset"))
            ? "int_parsing"
            : "value_error";
        var error = new ValidationException(
            name == null ? "param" : name,
            "Invalid query parameter value",
            type
        );
        return handleValidation(error, request);
    }

    @ExceptionHandler(HttpRequestMethodNotSupportedException.class)
    public ResponseEntity<Map<String, Object>> handleMethodNotAllowed(
        HttpRequestMethodNotSupportedException exception,
        HttpServletRequest request
    ) {
        var error = new ApiError(ErrorCode.METHOD_NOT_ALLOWED, "Method Not Allowed");
        return response(error, RequestIdResolver.fromRequest(request));
    }

    @ExceptionHandler(Exception.class)
    public ResponseEntity<Map<String, Object>> handleUnexpected(
        Exception exception,
        HttpServletRequest request
    ) {
        var requestId = RequestIdResolver.fromRequest(request);
        LOG.error(
            "unhandled_api_error request_id={} error_type={}",
            requestId,
            exception.getClass().getSimpleName(),
            exception
        );
        var error = new ApiError(
            ErrorCode.INTERNAL_ERROR,
            "Internal server error"
        );
        return response(error, requestId);
    }

    private static Map<String, Object> violationToMap(FieldViolation violation) {
        var map = new LinkedHashMap<String, Object>();
        map.put("path", violation.path());
        map.put("reason", truncate(violation.reason(), 300));
        map.put("type", truncate(violation.type(), 100));
        return map;
    }

    private static String truncate(String value, int maxLength) {
        if (value == null) {
            return "";
        }
        return value.length() <= maxLength
            ? value
            : value.substring(0, maxLength);
    }

    private static ResponseEntity<Map<String, Object>> response(
        ApiError error,
        String requestId
    ) {
        var headers = new HttpHeaders();
        headers.set(RequestIdResolver.HEADER, requestId);
        headers.setContentType(MediaType.APPLICATION_JSON);
        if (error.code() == ErrorCode.UNAUTHENTICATED
            || error.code() == ErrorCode.FORBIDDEN_ACTION) {
            headers.set(HttpHeaders.WWW_AUTHENTICATE, "Bearer");
        }
        return new ResponseEntity<>(
            error.payload(requestId).toMap(),
            headers,
            HttpStatus.valueOf(error.statusCode())
        );
    }
}
