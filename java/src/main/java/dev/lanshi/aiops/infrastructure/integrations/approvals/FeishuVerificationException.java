package dev.lanshi.aiops.infrastructure.integrations.approvals;

/**
 * Feishu event verification, signature or decryption failure.
 */
public final class FeishuVerificationException extends FeishuException {

    public FeishuVerificationException(String message) {
        super(message);
    }
}
