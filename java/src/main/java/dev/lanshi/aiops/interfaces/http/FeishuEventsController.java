package dev.lanshi.aiops.interfaces.http;

import dev.lanshi.aiops.application.feishu.FeishuService;
import dev.lanshi.aiops.domain.error.ApiError;
import dev.lanshi.aiops.domain.error.ErrorCode;
import dev.lanshi.aiops.infrastructure.config.Settings;
import dev.lanshi.aiops.infrastructure.integrations.approvals.FeishuEvent;
import dev.lanshi.aiops.infrastructure.integrations.approvals.FeishuEventParser;
import dev.lanshi.aiops.infrastructure.integrations.approvals.FeishuException;
import dev.lanshi.aiops.infrastructure.integrations.approvals.FeishuNotConfiguredException;
import dev.lanshi.aiops.infrastructure.integrations.approvals.FeishuVerificationException;
import jakarta.servlet.http.HttpServletRequest;
import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.Map;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Inbound Feishu app bot event endpoint (URL verification, message events and
 * interactive approval card callbacks).
 */
@RestController
public final class FeishuEventsController {

    private final Settings settings;
    private final FeishuService feishuService;

    public FeishuEventsController(
        Settings settings,
        FeishuService feishuService
    ) {
        this.settings = settings;
        this.feishuService = feishuService;
    }

    @PostMapping("/api/v1/feishu/events")
    public ResponseEntity<Map<String, Object>> feishuEvents(
        HttpServletRequest request
    ) throws IOException {
        var raw = request.getInputStream().readAllBytes();
        if (raw.length > settings.maxRequestBytes()) {
            throw new ApiError(
                ErrorCode.REQUEST_TOO_LARGE,
                "Feishu event body exceeds configured limit"
            );
        }
        FeishuEvent envelope;
        try {
            envelope = FeishuEventParser.parse(
                raw,
                new FeishuEventParser.Headers(
                    request.getHeader("X-Lark-Request-Timestamp"),
                    request.getHeader("X-Lark-Request-Nonce"),
                    request.getHeader("X-Lark-Signature")
                ),
                settings
            );
        } catch (FeishuNotConfiguredException exception) {
            var body = new LinkedHashMap<String, Object>();
            body.put("ok", false);
            body.put("error", "FEISHU_NOT_CONFIGURED");
            body.put("message", exception.getMessage());
            return ResponseEntity.status(503).body(body);
        } catch (FeishuVerificationException exception) {
            var body = new LinkedHashMap<String, Object>();
            body.put("ok", false);
            body.put("error", "FEISHU_EVENT_REJECTED");
            return ResponseEntity.status(403).body(body);
        }
        if ("challenge".equals(envelope.kind())) {
            var body = new LinkedHashMap<String, Object>();
            body.put("challenge", envelope.challenge());
            return ResponseEntity.ok(body);
        }
        if (
            "card_action".equals(envelope.kind())
                || (
                    envelope.eventType() != null
                        && envelope.eventType().startsWith(
                            "card.action.trigger"
                        )
                )
        ) {
            try {
                return ResponseEntity.ok(
                    feishuService.handleCardAction(envelope)
                );
            } catch (FeishuException exception) {
                var error = new LinkedHashMap<String, Object>();
                error.put("code", "FEISHU_CARD_PROCESSING_FAILED");
                var toast = new LinkedHashMap<String, Object>();
                toast.put("type", "error");
                toast.put(
                    "content",
                    "审批卡片处理失败，请重试或打开 Dashboard"
                );
                var body = new LinkedHashMap<String, Object>();
                body.put("ok", true);
                body.put("accepted", false);
                body.put("error", error);
                body.put("toast", toast);
                return ResponseEntity.ok(body);
            }
        }
        try {
            return ResponseEntity.ok(
                feishuService.handleMessage(envelope)
            );
        } catch (FeishuException exception) {
            var body = new LinkedHashMap<String, Object>();
            body.put("ok", false);
            body.put("error", "FEISHU_EVENT_PROCESSING_FAILED");
            return ResponseEntity.status(500).body(body);
        }
    }
}
