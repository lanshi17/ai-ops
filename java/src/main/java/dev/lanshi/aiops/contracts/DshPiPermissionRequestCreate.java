package dev.lanshi.aiops.contracts;

import com.fasterxml.jackson.annotation.JsonProperty;

/**
 * Request model for registering a dsh-pi tool permission request.
 */
public record DshPiPermissionRequestCreate(
    @JsonProperty("request_id") String requestId,
    @JsonProperty("session_id") String sessionId,
    @JsonProperty("tool_name") String toolName,
    @JsonProperty("call_id") String callId,
    @JsonProperty("reason") String reason,
    @JsonProperty("ttl_seconds") Integer ttlSeconds
) {

    public DshPiPermissionRequestCreate {
        requestId = ContractChecks.optionalTrimmedOrNull(
            requestId,
            "request_id",
            80
        );
        sessionId = ContractChecks.optionalTrimmedOrNull(
            sessionId,
            "session_id",
            128
        );
        toolName = ContractChecks.requiredTrimmed(toolName, "tool_name", 128);
        callId = ContractChecks.optionalTrimmedOrNull(callId, "call_id", 128);
        reason = ContractChecks.optionalTrimmedOrNull(reason, "reason", 2000);
        ttlSeconds = ttlSeconds == null ? Integer.valueOf(600) : ttlSeconds;
        ContractChecks.checkRange(ttlSeconds, "ttl_seconds", 5, 86400);
    }
}
