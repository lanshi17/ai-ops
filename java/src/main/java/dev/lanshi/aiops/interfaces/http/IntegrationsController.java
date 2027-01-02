package dev.lanshi.aiops.interfaces.http;

import dev.lanshi.aiops.application.incident.IncidentService;
import dev.lanshi.aiops.domain.error.ApiError;
import dev.lanshi.aiops.domain.error.ErrorCode;
import dev.lanshi.aiops.infrastructure.config.Settings;
import dev.lanshi.aiops.infrastructure.integrations.approvals.CallbackNormalizer;
import dev.lanshi.aiops.infrastructure.json.JsonCodec;
import dev.lanshi.aiops.infrastructure.security.CallbackSigner;
import jakarta.servlet.http.HttpServletRequest;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Signed notification-hub callback and future integration webhook endpoints.
 */
@RestController
public final class IntegrationsController {

    private final Settings settings;
    private final IncidentService incidentService;
    private final JsonCodec codec;

    public IntegrationsController(
        Settings settings,
        IncidentService incidentService,
        JsonCodec codec
    ) {
        this.settings = settings;
        this.incidentService = incidentService;
        this.codec = codec;
    }

    @PostMapping("/api/v1/callbacks/notification-hub")
    public Map<String, Object> notificationCallback(
        HttpServletRequest request
    ) throws IOException {
        var raw = request.getInputStream().readAllBytes();
        if (raw.length > settings.maxRequestBytes()) {
            throw new ApiError(
                ErrorCode.REQUEST_TOO_LARGE,
                "Callback body exceeds configured limit"
            );
        }
        var timestamp = firstHeader(
            request,
            "X-Notify-Timestamp",
            "X-AIOPS-Timestamp"
        );
        var signature = firstHeader(
            request,
            "X-Notify-Signature",
            "X-AIOPS-Signature"
        );
        var verification = CallbackSigner.verifyCallbackSignature(
            settings.callbackSecret(),
            timestamp,
            raw,
            signature,
            settings.callbackToleranceSeconds(),
            null
        );
        if (!verification.ok()) {
            throw new ApiError(
                callbackErrorCode(verification.errorCode()),
                verification.message() == null
                    ? "Callback rejected"
                    : verification.message()
            );
        }
        Object payload;
        try {
            payload = codec.parse(
                new String(raw, StandardCharsets.UTF_8)
            );
        } catch (RuntimeException exception) {
            throw new ApiError(
                ErrorCode.BAD_REQUEST,
                "Callback body is not valid JSON"
            );
        }
        var envelope = CallbackNormalizer.normalize(payload);
        return incidentService.processCallback(envelope);
    }

    private static String firstHeader(
        HttpServletRequest request,
        String primary,
        String fallback
    ) {
        var value = request.getHeader(primary);
        return value != null && !value.isEmpty()
            ? value
            : request.getHeader(fallback);
    }

    private static ErrorCode callbackErrorCode(String code) {
        if (code == null || code.isEmpty()) {
            return ErrorCode.CALLBACK_SIGNATURE_INVALID;
        }
        try {
            return ErrorCode.valueOf(code);
        } catch (IllegalArgumentException exception) {
            return ErrorCode.CALLBACK_SIGNATURE_INVALID;
        }
    }
}
