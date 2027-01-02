package dev.lanshi.aiops.infrastructure.integrations.approvals;

/**
 * Base error for Feishu adapter failures.
 */
public class FeishuException extends RuntimeException {

    public FeishuException(String message) {
        super(message);
    }
}
