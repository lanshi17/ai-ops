package dev.lanshi.aiops.contracts;

import com.fasterxml.jackson.annotation.JsonProperty;
import java.time.Instant;
import java.util.regex.Pattern;

/**
 * Request model for uploading a machine hardware resource snapshot.
 */
public record ResourceSnapshotCreate(
    @JsonProperty("schema_version") Integer schemaVersion,
    @JsonProperty("collected_at") Instant collectedAt,
    @JsonProperty("source") String source,
    @JsonProperty("hostname") String hostname,
    @JsonProperty("os") String os,
    @JsonProperty("kernel") String kernel,
    @JsonProperty("cpu") ResourceCpuMetrics cpu,
    @JsonProperty("memory") ResourceMemoryMetrics memory,
    @JsonProperty("disk") ResourceDiskMetrics disk,
    @JsonProperty("gpu") ResourceGpuMetrics gpu,
    @JsonProperty("network") ResourceNetworkMetrics network,
    @JsonProperty("uptime_seconds") Double uptimeSeconds
) {

    private static final Pattern SOURCE_PATTERN = Pattern.compile(
        "[a-z][a-z0-9_.-]{0,31}"
    );

    public ResourceSnapshotCreate {
        schemaVersion = ContractChecks.literalOne(schemaVersion, "schema_version");
        if (collectedAt == null) {
            throw new ValidationException(
                "collected_at",
                "Field required",
                "missing"
            );
        }
        source = source == null ? "ssh" : source;
        ContractChecks.checkMaxLength(source, "source", 32);
        source = source.strip().toLowerCase();
        if (!SOURCE_PATTERN.matcher(source).matches()) {
            throw new ValidationException(
                "source",
                "source has invalid format",
                "value_error"
            );
        }
        hostname = cleanOptionalText(hostname);
        os = cleanOptionalText(os);
        kernel = cleanOptionalText(kernel);
        if (cpu == null) {
            throw new ValidationException("cpu", "Field required", "missing");
        }
        if (memory == null) {
            throw new ValidationException("memory", "Field required", "missing");
        }
        if (disk == null) {
            throw new ValidationException("disk", "Field required", "missing");
        }
        gpu = gpu == null ? new ResourceGpuMetrics(null, null, null) : gpu;
        if (network == null) {
            throw new ValidationException(
                "network",
                "Field required",
                "missing"
            );
        }
        uptimeSeconds = ContractChecks.finiteDouble(
            uptimeSeconds,
            "uptime_seconds",
            0,
            Double.MAX_VALUE
        );
    }

    private static String cleanOptionalText(String value) {
        if (value == null) {
            return null;
        }
        ContractChecks.checkMaxLength(value, "text", 256);
        var text = value.strip();
        if (text.isEmpty()) {
            return null;
        }
        ContractChecks.rejectControlChars(text, "text");
        return text;
    }
}
