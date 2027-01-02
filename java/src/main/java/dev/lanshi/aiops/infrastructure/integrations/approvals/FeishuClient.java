package dev.lanshi.aiops.infrastructure.integrations.approvals;

import dev.lanshi.aiops.infrastructure.json.JsonCodec;
import dev.lanshi.aiops.infrastructure.security.Redactor;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import tools.jackson.databind.json.JsonMapper;

/**
 * Minimal Feishu Open API client for bot replies and interactive cards.
 */
public final class FeishuClient implements FeishuReplyClient {

    public static final double FEISHU_REPLY_TIMEOUT_SECONDS = 10.0;
    private static final JsonCodec CODEC = new JsonCodec(
        JsonMapper.builder().build()
    );

    private final String appId;
    private final String appSecret;
    private final String baseUrl;
    private final double timeoutSeconds;
    private final ApprovalHttpTransport transport;
    private final Object tokenLock = new Object();
    private String token;
    private long tokenExpiresAtNanos;

    public FeishuClient(String appId, String appSecret) {
        this(
            appId,
            appSecret,
            "https://open.feishu.cn",
            FEISHU_REPLY_TIMEOUT_SECONDS,
            new JdkApprovalHttpTransport()
        );
    }

    public FeishuClient(
        String appId,
        String appSecret,
        String apiBaseUrl,
        double timeoutSeconds,
        ApprovalHttpTransport transport
    ) {
        if (
            appId == null || appId.isBlank()
                || appSecret == null || appSecret.isBlank()
        ) {
            throw new FeishuNotConfiguredException(
                "Feishu app credentials are not configured"
            );
        }
        this.appId = appId;
        this.appSecret = appSecret;
        this.baseUrl = DashboardLinks.stripTrailingSlash(
            apiBaseUrl == null ? "https://open.feishu.cn" : apiBaseUrl
        );
        this.timeoutSeconds = timeoutSeconds;
        this.transport = Objects.requireNonNull(transport, "transport");
    }

    @Override
    public void close() {
        transport.close();
    }

    public String replyText(String messageId, String text) {
        var accessToken = tenantAccessToken();
        var url = baseUrl
            + "/open-apis/im/v1/messages/"
            + DashboardLinks.encodePathSegment(messageId)
            + "/reply";
        var content = new LinkedHashMap<String, Object>();
        content.put("text", text);
        var body = new LinkedHashMap<String, Object>();
        body.put("msg_type", "text");
        body.put("content", CODEC.write(content));
        var data = authorizedPost(
            url,
            accessToken,
            body,
            "Feishu reply failed"
        );
        return messageId(data);
    }

    public String sendCard(String receiveId, Map<String, Object> card) {
        return sendCard(receiveId, card, "chat_id");
    }

    public String sendCard(
        String receiveId,
        Map<String, Object> card,
        String receiveIdType
    ) {
        var accessToken = tenantAccessToken();
        var url = baseUrl
            + "/open-apis/im/v1/messages?receive_id_type="
            + DashboardLinks.encodePathSegment(
                receiveIdType == null ? "chat_id" : receiveIdType
            );
        var body = new LinkedHashMap<String, Object>();
        body.put("receive_id", receiveId);
        body.put("msg_type", "interactive");
        body.put("content", CODEC.write(card));
        var data = authorizedPost(
            url,
            accessToken,
            body,
            "Feishu card send failed"
        );
        return messageId(data);
    }

    private String tenantAccessToken() {
        synchronized (tokenLock) {
            if (
                token != null
                    && System.nanoTime() < tokenExpiresAtNanos
            ) {
                return token;
            }
            var body = new LinkedHashMap<String, Object>();
            body.put("app_id", appId);
            body.put("app_secret", appSecret);
            var response = post(
                baseUrl
                    + "/open-apis/auth/v3/tenant_access_token/internal",
                new LinkedHashMap<String, String>(),
                body
            );
            var data = readObject(response);
            if (
                response.statusCode() != 200
                    || apiCode(data) != 0
            ) {
                throw new FeishuApiException(
                    "Feishu tenant token request failed: "
                        + apiDetail(data, response.statusCode())
                );
            }
            var issued = data.get("tenant_access_token");
            if (!(issued instanceof String text) || text.isEmpty()) {
                throw new FeishuApiException(
                    "Feishu tenant token response is empty"
                );
            }
            long expireSeconds = data.get("expire") instanceof Number number
                ? number.longValue()
                : 7200L;
            long cacheSeconds = Math.max(60L, expireSeconds - 60L);
            token = text;
            tokenExpiresAtNanos = System.nanoTime()
                + cacheSeconds * 1_000_000_000L;
            return token;
        }
    }

    private Map<String, Object> authorizedPost(
        String url,
        String accessToken,
        Map<String, Object> body,
        String errorMessage
    ) {
        var headers = new LinkedHashMap<String, String>();
        headers.put("Authorization", "Bearer " + accessToken);
        var response = post(url, headers, body);
        var data = readObject(response);
        if (
            response.statusCode() != 200
                || apiCode(data) != 0
        ) {
            throw new FeishuApiException(
                errorMessage
                    + ": "
                    + apiDetail(data, response.statusCode())
            );
        }
        return data;
    }

    private ApprovalHttpTransport.Response post(
        String url,
        Map<String, String> headers,
        Map<String, Object> body
    ) {
        headers.put("Content-Type", "application/json");
        try {
            return transport.send(
                new ApprovalHttpTransport.Request(
                    "POST",
                    URI.create(url),
                    headers,
                    CODEC.write(body),
                    Duration.ofNanos(
                        Math.max(
                            1L,
                            (long) Math.ceil(
                                timeoutSeconds * 1_000_000_000.0
                            )
                        )
                    )
                )
            );
        } catch (ApprovalHttpTransportException exception) {
            throw new FeishuException(
                "Feishu request failed: " + exception.getMessage()
            );
        }
    }

    private static Map<String, Object> readObject(
        ApprovalHttpTransport.Response response
    ) {
        var bytes = response.body();
        if (bytes == null || bytes.length == 0) {
            return Map.of();
        }
        try {
            var data = CODEC.readMap(
                new String(bytes, StandardCharsets.UTF_8)
            );
            return data == null ? Map.of() : data;
        } catch (RuntimeException exception) {
            throw new FeishuApiException(
                "Feishu API returned non-JSON"
            );
        }
    }

    private static int apiCode(Map<String, Object> data) {
        return data.get("code") instanceof Number code
            ? code.intValue()
            : -1;
    }

    private static String apiDetail(
        Map<String, Object> data,
        int statusCode
    ) {
        var detail = NotificationTemplates.firstTruthy(data.get("msg"));
        var text = detail == null
            ? "HTTP " + statusCode
            : String.valueOf(detail);
        return Redactor.redactText(text, 200);
    }

    private static String messageId(Map<String, Object> data) {
        var result = data.get("data");
        if (result instanceof Map<?, ?> map) {
            var id = map.get("message_id");
            if (id != null && !String.valueOf(id).isEmpty()) {
                return String.valueOf(id);
            }
        }
        return null;
    }
}
