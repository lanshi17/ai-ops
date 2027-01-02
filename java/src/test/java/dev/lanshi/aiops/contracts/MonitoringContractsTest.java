package dev.lanshi.aiops.contracts;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.lanshi.aiops.domain.time.Timestamps;
import java.time.Instant;
import java.time.LocalDate;
import java.util.List;
import java.util.Map;
import java.util.Collections;
import org.junit.jupiter.api.Test;

class MonitoringContractsTest {

    private static final Instant AT = Instant.parse("2026-12-28T08:00:00Z");

    private static ValidationException rejected(Runnable action) {
        try {
            action.run();
        } catch (ValidationException exception) {
            return exception;
        }
        throw new AssertionError("expected ValidationException");
    }

    private static ResourceSnapshotCreate snapshot() {
        return new ResourceSnapshotCreate(
            1,
            AT,
            "SSH",
            " monitor-host ",
            " Linux ",
            " Linux 6.8 ",
            new ResourceCpuMetrics(12.5, 0.5, 0.4, 0.3, 8),
            new ResourceMemoryMetrics(
                16L * 1024 * 1024 * 1024,
                8L * 1024 * 1024 * 1024,
                8L * 1024 * 1024 * 1024,
                50.0,
                2L * 1024 * 1024 * 1024,
                0L,
                0.0
            ),
            new ResourceDiskMetrics("/", 100L, 40L, 60L, 40.0),
            new ResourceGpuMetrics(
                true,
                1,
                List.of(new ResourceGpuDevice(0, "NVIDIA Test GPU", 16384.0, 4096.0, 25.0, 42.5))
            ),
            new ResourceNetworkMetrics(
                List.of(new ResourceNetworkInterface(" eth0 ", 1000L, 2000L, 10L, 20L, 0L, 0L)),
                1000L,
                2000L
            ),
            3600.5
        );
    }

    @Test
    void resourceSnapshotAcceptsAndNormalizesPayload() {
        var snapshot = snapshot();
        assertThat(snapshot.schemaVersion()).isEqualTo(1);
        assertThat(snapshot.source()).isEqualTo("ssh");
        assertThat(snapshot.hostname()).isEqualTo("monitor-host");
        assertThat(snapshot.os()).isEqualTo("Linux");
        assertThat(snapshot.gpu().devices()).singleElement()
            .extracting(ResourceGpuDevice::name)
            .isEqualTo("NVIDIA Test GPU");
        assertThat(snapshot.network().interfaces().getFirst().name())
            .isEqualTo("eth0");
    }

    @Test
    void resourceSnapshotRejectsInvalidNumericAndNestedFields() {
        assertThat(rejected(() -> new ResourceCpuMetrics(101.0, null, null, null, null))
            .errors()
            .getFirst()
            .path()).isEqualTo("usage_percent");
        assertThat(rejected(() -> new ResourceCpuMetrics(Double.NaN, null, null, null, null))
            .errors()
            .getFirst()
            .reason()).isEqualTo("value must be finite");
        assertThat(rejected(() -> new ResourceMemoryMetrics(null, 0L, null, null, null, null, null))
            .errors()
            .getFirst()
            .type()).isEqualTo("missing");
        assertThat(rejected(() -> new ResourceMemoryMetrics(1L, -1L, null, null, null, null, null))
            .errors()
            .getFirst()
            .path()).isEqualTo("used_bytes");
        assertThat(rejected(() -> new ResourceNetworkInterface(
            "bad name",
            0L,
            0L,
            null,
            null,
            null,
            null
        )).errors().getFirst().reason())
            .isEqualTo("network interface name has invalid format");
        assertThat(rejected(() -> new ResourceSnapshotCreate(
            2,
            AT,
            null,
            null,
            null,
            null,
            new ResourceCpuMetrics(null, null, null, null, null),
            new ResourceMemoryMetrics(0L, 0L, null, null, null, null, null),
            new ResourceDiskMetrics("/", 0L, 0L, null, null),
            null,
            new ResourceNetworkMetrics(null, null, null),
            null
        )).errors().getFirst().reason()).isEqualTo("Input should be 1");
    }

    private static NetworkAttackDailyCreate daily(
        String day,
        int attempts,
        int blocked,
        int uniqueSources
    ) {
        var ips = uniqueSources <= 1
            ? List.of("203.0.113.10")
            : List.of("203.0.113.10", "198.51.100.7", "203.0.113.10");
        var topSources = uniqueSources <= 1
            ? List.of(new NetworkAttackSource("203.0.113.10", 2))
            : List.of(
                new NetworkAttackSource("203.0.113.10", 3),
                new NetworkAttackSource("198.51.100.7", 2)
            );
        return new NetworkAttackDailyCreate(
            LocalDate.parse(day),
            attempts,
            blocked,
            uniqueSources,
            null,
            topSources,
            ips,
            Map.of("ufw_block", 4, "ssh_auth_failure", 1),
            Map.of("ufw", 4, "sshd", 1),
            Map.of("block", 4, "rejected", 1),
            null,
            null
        );
    }

    @Test
    void attackDailyAppliesDefaultsAndValidatesRelations() {
        var daily = daily("2026-12-28", 5, 5, 2);
        assertThat(daily.uniqueBlockedSources()).isEqualTo(2);
        assertThat(daily.sourceIps()).containsExactly("203.0.113.10", "198.51.100.7");
        assertThat(daily.topSources().getFirst().ip()).isEqualTo("203.0.113.10");
        assertThat(daily.byType()).containsEntry("ufw_block", 4);

        assertThat(rejected(() -> daily("2026-12-28", 5, 6, 2))
            .errors()
            .getFirst()
            .reason()).contains("blocked must not exceed attempts");
        assertThat(rejected(() -> new NetworkAttackDailyCreate(
            LocalDate.parse("2026-12-28"),
            5,
            5,
            1,
            2,
            List.of(),
            List.of(),
            null,
            null,
            null,
            null,
            null
        )).errors().getFirst().reason())
            .contains("unique_blocked_sources must not exceed unique_sources");
        assertThat(rejected(() -> new NetworkAttackDailyCreate(
            LocalDate.parse("2026-12-28"),
            5,
            5,
            1,
            1,
            List.of(),
            List.of("203.0.113.10", "198.51.100.7"),
            null,
            null,
            null,
            null,
            null
        )).errors().getFirst().reason()).contains("source_ips must not exceed unique_sources");
        assertThat(rejected(() -> new NetworkAttackDailyCreate(
            LocalDate.parse("2026-12-28"),
            5,
            5,
            2,
            2,
            List.of(),
            List.of(),
            null,
            null,
            null,
            AT,
            AT.minusSeconds(1)
        )).errors().getFirst().reason()).contains("last_seen_at must not be before first_seen_at");
        assertThat(rejected(() -> new NetworkAttackDailyCreate(
            LocalDate.parse("2026-12-28"),
            0,
            0,
            0,
            null,
            List.of(),
            List.of(),
            Map.of("a", -1),
            null,
            null,
            null,
            null
        )).errors().getFirst().reason()).contains("values must be non-negative integers");
    }

    @Test
    void attackReportValidatesDaysAndEvents() {
        var daily = daily("2026-12-28", 5, 5, 2);
        var previous = daily("2026-12-27", 2, 2, 1);
        var event = new CollectedNetworkEvent(
            " ext-1 ",
            " UFW ",
            " ufw_block ",
            " HIGH ",
            " BLOCKED ",
            "203.0.113.10",
            null,
            null,
            " TCP ",
            AT,
            null,
            null
        );
        var report = new NetworkAttackReportCreate(
            1,
            AT,
            " SSH ",
            7,
            List.of(daily, previous),
            List.of(event)
        );
        assertThat(report.source()).isEqualTo("ssh");
        assertThat(report.events()).singleElement()
            .extracting(CollectedNetworkEvent::occurrences)
            .isEqualTo(1);
        assertThat(report.events().getFirst().action()).isEqualTo("blocked");
        assertThat(report.events().getFirst().details()).isEmpty();

        assertThat(rejected(() -> new NetworkAttackReportCreate(
            1,
            AT,
            null,
            7,
            List.of(daily, daily),
            List.of()
        )).errors().getFirst().reason()).contains("daily entries must have unique days");
        assertThat(rejected(() -> new NetworkAttackReportCreate(
            1,
            AT,
            null,
            1,
            List.of(daily, previous),
            List.of()
        )).errors().getFirst().reason()).contains("daily entries exceed window_days");
        assertThat(rejected(() -> new NetworkAttackReportCreate(
            1,
            AT,
            null,
            7,
            List.of(),
            Collections.nCopies(101, event)
        )).errors().getFirst().path()).isEqualTo("events");
        assertThat(rejected(() -> new CollectedNetworkEvent(
            "ext",
            "manual",
            "scan",
            "high",
            null,
            "not-ip",
            null,
            null,
            null,
            AT,
            null,
            null
        )).errors().getFirst().reason())
            .isEqualTo("ip fields must be valid IP addresses");
        assertThat(ContractChecks.parseOccurredAt("2026-12-28T08:00:00Z"))
            .isEqualTo(AT);
        assertThat(ContractChecks.parseOccurredAt(null)).isNotNull();
        assertThat(Timestamps.isoformatZ(ContractChecks.parseOccurredAt(null)))
            .endsWith("Z");
    }
}
