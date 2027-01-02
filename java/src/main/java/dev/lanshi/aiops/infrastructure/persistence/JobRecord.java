package dev.lanshi.aiops.infrastructure.persistence;

import java.time.Instant;
import java.util.Map;

/**
 * Persistence snapshot of a job row.
 */
public record JobRecord(
    long id,
    String jobId,
    String incidentId,
    String machineId,
    String source,
    String action,
    String target,
    Map<String, Object> params,
    String paramsHash,
    String riskLevel,
    String status,
    String idempotencyKey,
    String leaseTokenHash,
    Instant leaseExpiresAt,
    int leaseSeconds,
    int attempts,
    int maxAttempts,
    String requestedBy,
    Map<String, Object> result,
    Map<String, Object> error,
    Integer exitCode,
    String logSummary,
    Instant createdAt,
    Instant updatedAt,
    Instant claimedAt,
    Instant startedAt,
    Instant finishedAt
) {

    public JobRecord withClaimed(
        String newMachineId,
        String leaseTokenHash,
        Instant leaseExpiresAt,
        int leaseSeconds,
        int attempts,
        Instant claimedAt,
        Instant now
    ) {
        return new JobRecord(
            id,
            jobId,
            incidentId,
            newMachineId,
            source,
            action,
            target,
            params,
            paramsHash,
            riskLevel,
            "CLAIMED",
            idempotencyKey,
            leaseTokenHash,
            leaseExpiresAt,
            leaseSeconds,
            attempts,
            maxAttempts,
            requestedBy,
            result,
            error,
            exitCode,
            logSummary,
            createdAt,
            now,
            claimedAt,
            startedAt,
            finishedAt
        );
    }

    public JobRecord withHeartbeat(
        Instant leaseExpiresAt,
        String status,
        Instant startedAt,
        Instant now
    ) {
        return new JobRecord(
            id,
            jobId,
            incidentId,
            machineId,
            source,
            action,
            target,
            params,
            paramsHash,
            riskLevel,
            status,
            idempotencyKey,
            leaseTokenHash,
            leaseExpiresAt,
            leaseSeconds,
            attempts,
            maxAttempts,
            requestedBy,
            result,
            error,
            exitCode,
            logSummary,
            createdAt,
            now,
            claimedAt,
            startedAt,
            finishedAt
        );
    }

    public JobRecord withFinished(
        String status,
        Map<String, Object> result,
        Map<String, Object> error,
        Integer exitCode,
        String logSummary,
        Instant finishedAt,
        Instant now
    ) {
        return new JobRecord(
            id,
            jobId,
            incidentId,
            machineId,
            source,
            action,
            target,
            params,
            paramsHash,
            riskLevel,
            status,
            idempotencyKey,
            null,
            null,
            leaseSeconds,
            attempts,
            maxAttempts,
            requestedBy,
            result,
            error,
            exitCode,
            logSummary,
            createdAt,
            now,
            claimedAt,
            startedAt,
            finishedAt
        );
    }

    public JobRecord withReclaimed(String status, Instant now) {
        return new JobRecord(
            id,
            jobId,
            incidentId,
            machineId,
            source,
            action,
            target,
            params,
            paramsHash,
            riskLevel,
            status,
            idempotencyKey,
            null,
            null,
            leaseSeconds,
            attempts,
            maxAttempts,
            requestedBy,
            result,
            error,
            exitCode,
            logSummary,
            createdAt,
            now,
            claimedAt,
            startedAt,
            finishedAt
        );
    }

    public JobRecord withUpdatedAt(Instant now) {
        return new JobRecord(
            id,
            jobId,
            incidentId,
            machineId,
            source,
            action,
            target,
            params,
            paramsHash,
            riskLevel,
            status,
            idempotencyKey,
            leaseTokenHash,
            leaseExpiresAt,
            leaseSeconds,
            attempts,
            maxAttempts,
            requestedBy,
            result,
            error,
            exitCode,
            logSummary,
            createdAt,
            now,
            claimedAt,
            startedAt,
            finishedAt
        );
    }
}
