package dev.lanshi.aiops.contracts;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class AdditionalContractsTest {

    private static ValidationException rejected(Runnable action) {
        try {
            action.run();
        } catch (ValidationException exception) {
            return exception;
        }
        throw new AssertionError("expected ValidationException");
    }

    @Test
    void userAndTokenContractsNormalizeAndValidate() {
        var user = new UserCreate("  ADMIN ", "  Root User ", "admin", null, null);
        assertThat(user.username()).isEqualTo("admin");
        assertThat(user.displayName()).isEqualTo("Root User");
        assertThat(user.active()).isTrue();
        assertThat(user.machineScope()).isEmpty();
        var shortName = rejected(() -> new UserCreate("a", null, null, null, null));
        assertThat(shortName.errors().getFirst().type()).isEqualTo("string_too_short");
        var badRole = rejected(() -> new UserCreate("alice", null, "root", null, null));
        assertThat(badRole.errors().getFirst().type()).isEqualTo("literal_error");
        var scope = new UserCreate("alice", null, "operator", false, List.of("m1", "m2"));
        assertThat(scope.active()).isFalse();
        assertThat(scope.machineScope()).containsExactly("m1", "m2");

        var login = new AdminLoginRequest(" Admin ", " pass word ");
        assertThat(login.username()).isEqualTo("admin");
        assertThat(login.password()).isEqualTo(" pass word ");
        assertThat(rejected(() -> new AdminLoginRequest("admin", "bad\npass"))
            .errors()
            .getFirst()
            .reason()).isEqualTo("password must not contain control characters");

        var update = new UserUpdate(null, "viewer", true, List.of("m1"));
        assertThat(update.role()).isEqualTo("viewer");
        assertThat(rejected(() -> new UserUpdate(" ", null, null, null))
            .errors()
            .getFirst()
            .reason()).isEqualTo("display_name must not be empty");

        var token = new TokenCreate(" ci ", Instant.parse("2026-12-31T00:00:00Z"));
        assertThat(token.label()).isEqualTo("ci");
        assertThat(token.expiresAt()).isEqualTo(Instant.parse("2026-12-31T00:00:00Z"));
    }

    @Test
    void machineContractsNormalizeAndValidate() {
        var machine = new MachineCreate(
            " LSH-DEV ",
            " dev ",
            " 10.0.0.1 ",
            null,
            null,
            List.of("lab"),
            null,
            null,
            null,
            " lanshi ",
            null,
            null,
            " /tmp/manifest.yml "
        );
        assertThat(machine.machineId()).isEqualTo("lsh-dev");
        assertThat(machine.transport()).isEqualTo("local");
        assertThat(machine.environment()).isEqualTo("production");
        assertThat(machine.sshPort()).isEqualTo(22);
        assertThat(machine.enabled()).isTrue();
        assertThat(machine.name()).isEqualTo("dev");
        assertThat(machine.address()).isEqualTo("10.0.0.1");

        var badId = rejected(() -> new MachineCreate(
            "-bad",
            null,
            null,
            null,
            null,
            null,
            null,
            null,
            null,
            null,
            null,
            null,
            null
        ));
        assertThat(badId.errors().getFirst().reason())
            .isEqualTo("machine_id has invalid format");
        var badPort = rejected(() -> new MachineCreate(
            "edge-1",
            null,
            null,
            null,
            null,
            null,
            null,
            null,
            null,
            null,
            70000,
            null,
            null
        ));
        assertThat(badPort.errors().getFirst().path()).isEqualTo("ssh_port");

        var update = new MachineUpdate(
            " ",
            null,
            false,
            null,
            null,
            null,
            null,
            "ssh",
            null,
            2222,
            " KEY_ENV ",
            null
        );
        assertThat(update.name()).isEmpty();
        assertThat(update.transport()).isEqualTo("ssh");
        assertThat(update.sshKeyEnv()).isEqualTo("KEY_ENV");
        assertThat(rejected(() -> new MachineUpdate(
            null,
            null,
            null,
            null,
            null,
            null,
            null,
            "container",
            null,
            null,
            null,
            null
        )).errors().getFirst().type()).isEqualTo("literal_error");
    }

    @Test
    void jobContractsValidateTokensDefaultsAndSizes() {
        var job = new JobCreate(
            " service.restart ",
            " node-1 ",
            null,
            " INC-1 ",
            " m1 ",
            " idem-1 ",
            null,
            null,
            null,
            " operator "
        );
        assertThat(job.action()).isEqualTo("service.restart");
        assertThat(job.target()).isEqualTo("node-1");
        assertThat(job.riskLevel()).isEqualTo("medium");
        assertThat(job.params()).isEmpty();
        assertThat(job.requestedBy()).isEqualTo("operator");
        assertThat(rejected(() -> new JobCreate(
            "action",
            "target",
            null,
            null,
            null,
            null,
            null,
            9,
            null,
            null
        )).errors().getFirst().path()).isEqualTo("lease_seconds");

        var claim = new JobClaimRequest(null, 10);
        assertThat(claim.leaseSeconds()).isEqualTo(10);
        assertThat(rejected(() -> new JobHeartbeatRequest("short", null))
            .errors()
            .getFirst()
            .type()).isEqualTo("string_too_short");

        var complete = new JobCompleteRequest(
            "lease-token-1",
            Map.of("ok", true),
            0,
            12,
            " done \n"
        );
        assertThat(complete.logSummary()).isEqualTo("done");
        assertThat(rejected(() -> new JobCompleteRequest(
            "lease-token-1",
            null,
            null,
            -1,
            null
        )).errors().getFirst().path()).isEqualTo("duration_ms");

        var failed = new JobFailRequest(
            "lease-token-1",
            "boom",
            null,
            null,
            null,
            " failed "
        );
        assertThat(failed.error()).isEqualTo("boom");
        assertThat(failed.logSummary()).isEqualTo("failed");
        assertThat(rejected(() -> new JobFailRequest(
            "lease-token-1",
            123,
            null,
            null,
            null,
            null
        )).errors().getFirst().path()).isEqualTo("error");

        var log = new JobLogCreate(
            "lease-token-1",
            null,
            " started ",
            null
        );
        assertThat(log.level()).isEqualTo("info");
        assertThat(log.message()).isEqualTo("started");
        assertThat(rejected(() -> new JobLogCreate(
            "lease-token-1",
            null,
            "msg",
            Map.of("data", "a".repeat(16384))
        )).errors().getFirst().reason()).isEqualTo("data must not exceed 16 KiB");
    }

    @Test
    void operationsGovernanceContractsValidateRelations() {
        var start = Instant.parse("2026-12-21T08:00:00Z");
        var window = new MaintenanceWindowCreate(
            " maintenance ",
            " edge-1 ",
            " ",
            null,
            start,
            start.plusSeconds(60),
            null,
            null
        );
        assertThat(window.name()).isEqualTo("maintenance");
        assertThat(window.machineId()).isEqualTo("edge-1");
        assertThat(window.service()).isNull();
        assertThat(window.active()).isTrue();
        assertThat(rejected(() -> new MaintenanceWindowCreate(
            "maintenance",
            "edge-1",
            null,
            null,
            start,
            start,
            null,
            null
        )).errors().getFirst().reason()).contains("ends_at must be after starts_at");
        assertThat(rejected(() -> new MaintenanceWindowCreate(
            "maintenance",
            null,
            null,
            null,
            start,
            start.plusSeconds(60),
            null,
            null
        )).errors().getFirst().reason()).contains("window must match at least one");

        var scheduled = new ScheduledOpCreate(
            "nightly",
            "0 2 * * *",
            "service.restart",
            "node-1",
            null,
            null
        );
        assertThat(scheduled.enabled()).isTrue();
        assertThat(rejected(() -> new ScheduledOpCreate(
            "nightly",
            "bad",
            "action",
            "target",
            null,
            null
        )).errors().getFirst().path()).isEqualTo("cron");

        var rollout = new BatchRolloutCreate(
            "rollout",
            "service.restart",
            List.of(" a ", "b", "a"),
            null,
            null,
            null
        );
        assertThat(rollout.targets()).containsExactly("a", "b");
        assertThat(rollout.batchSize()).isEqualTo(1);
        assertThat(rollout.canary()).isTrue();
        assertThat(rejected(() -> new BatchRolloutCreate(
            "rollout",
            "action",
            List.of(),
            null,
            null,
            null
        )).errors().getFirst().reason()).contains("targets must not be empty");

        var change = new ChangeRecordCreate(
            null,
            " ",
            null,
            " deploy ",
            null,
            " ext-1 ",
            instant()
        );
        assertThat(change.source()).isEqualTo("platform");
        assertThat(change.machineId()).isNull();
        assertThat(change.summary()).isEqualTo("deploy");
        assertThat(change.details()).isEmpty();

        var knowledge = new KnowledgeEntryCreate(
            null,
            " runbook ",
            null,
            null,
            null,
            null,
            null
        );
        assertThat(knowledge.kind()).isEqualTo("runbook");
        assertThat(knowledge.summary()).isEmpty();

        var secret = new SecretReferenceCreate(
            " db_password ",
            null,
            " ops ",
            " ",
            null,
            null,
            null
        );
        assertThat(secret.backend()).isEqualTo("env");
        assertThat(secret.owner()).isEqualTo("ops");
        assertThat(secret.description()).isNull();
        assertThat(secret.active()).isTrue();

        var breakGlass = new BreakGlassCreate(
            " edge-1 ",
            null,
            " emergency ",
            start.plusSeconds(3600)
        );
        assertThat(breakGlass.justification()).isEqualTo("emergency");
        assertThat(rejected(() -> new BreakGlassCreate(
            null,
            null,
            "emergency",
            null
        )).errors().getFirst().path()).isEqualTo("expires_at");
    }

    private static Instant instant() {
        return Instant.parse("2026-12-21T08:00:00Z");
    }

    @Test
    void networkSecurityContractsNormalizeIpAndValidateEnums() {
        var event = new NetworkSecurityEventCreate(
            " MANUAL ",
            " port_scan ",
            " HIGH ",
            " 203.0.113.10 ",
            "2001:0DB8:0:0:0:0:0:1",
            22,
            " TCP ",
            null,
            " EDGE-1 ",
            " ",
            " rule-1 ",
            instant(),
            Map.of("api_key", "secret"),
            " ext-1 ",
            null
        );
        assertThat(event.sensor()).isEqualTo("manual");
        assertThat(event.eventType()).isEqualTo("port_scan");
        assertThat(event.severity()).isEqualTo("high");
        assertThat(event.srcIp()).isEqualTo("203.0.113.10");
        assertThat(event.dstIp()).isEqualTo("2001:db8::1");
        assertThat(event.protocol()).isEqualTo("tcp");
        assertThat(event.action()).isEqualTo("detected");
        assertThat(event.machineId()).isEqualTo("edge-1");
        assertThat(event.target()).isNull();
        assertThat(event.createIncident()).isTrue();

        var badIp = rejected(() -> new NetworkSecurityEventCreate(
            "manual",
            "scan",
            "high",
            "999.1.1.1",
            null,
            null,
            null,
            null,
            null,
            null,
            null,
            null,
            null,
            null,
            null
        ));
        assertThat(badIp.errors().getFirst().reason())
            .isEqualTo("src_ip must be a valid IP address");
        var badSensor = rejected(() -> new NetworkSecurityEventCreate(
            "-bad",
            "scan",
            "high",
            null,
            null,
            null,
            null,
            null,
            null,
            null,
            null,
            null,
            null,
            null,
            null
        ));
        assertThat(badSensor.errors().getFirst().reason())
            .isEqualTo("sensor has invalid format");

        var status = new NetworkSecurityEventStatusRequest(" MITIGATED ", " done ");
        assertThat(status.status()).isEqualTo("mitigated");
        assertThat(status.note()).isEqualTo("done");
        assertThat(rejected(() -> new NetworkSecurityEventStatusRequest("open", null))
            .errors()
            .getFirst()
            .reason()).isEqualTo(
                "status must be one of acknowledged, mitigated, closed, false_positive"
            );

        var rule = new NetworkBlockRuleCreate(
            " 203.0.113.55/24 ",
            " blocked ",
            null,
            " "
        );
        assertThat(rule.indicator()).isEqualTo("203.0.113.0/24");
        assertThat(rule.reason()).isEqualTo("blocked");
        assertThat(rule.sourceEventId()).isNull();
        var badRule = rejected(() -> new NetworkBlockRuleCreate(
            "not-an-ip",
            "reason",
            null,
            null
        ));
        assertThat(badRule.errors().getFirst().reason())
            .isEqualTo("indicator must be a valid IPv4/IPv6 address or CIDR");
    }
}
