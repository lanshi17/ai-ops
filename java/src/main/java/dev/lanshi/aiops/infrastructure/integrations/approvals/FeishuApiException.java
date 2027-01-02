package dev.lanshi.aiops.infrastructure.integrations.approvals;

/**
 * Feishu Open API rejected a request or returned an invalid response.
 */
public final class FeishuApiException extends FeishuException {

    public FeishuApiException(String message) {
        super(message);
    }
}
