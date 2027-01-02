package dev.lanshi.aiops.infrastructure.integrations.approvals;

/**
 * Feishu application credentials are missing.
 */
public final class FeishuNotConfiguredException extends FeishuException {

    public FeishuNotConfiguredException(String message) {
        super(message);
    }
}
