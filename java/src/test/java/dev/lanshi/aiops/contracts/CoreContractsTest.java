package dev.lanshi.aiops.contracts;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.json.JsonMapper;

class CoreContractsTest {

    private static ValidationException rejected(Runnable action) {
        try {
            action.run();
        } catch (ValidationException exception) {
            return exception;
        }
        throw new AssertionError("expected ValidationException");
    }

    @Test
    void incidentCreateNormalizesAndValidatesFields() {
        var alert = new LinkedHashMap<String, Object>();
        alert.put("alert_name", "HighErrorRate");
        var incident = new IncidentCreate(
            "  ALERTMANAGER ",
            " payments ",
            " node-1 ",
            " HIGH ",
            " fp-1 ",
            " LSH-DEV ",
            alert,
            Instant.parse("2026-12-21T07:00:00Z")
        );
        assertThat(incident.source()).isEqualTo("alertmanager");
        assertThat(incident.service()).isEqualTo("payments");
        assertThat(incident.target()).isEqualTo("node-1");
        assertThat(incident.severity()).isEqualTo("high");
        assertThat(incident.fingerprint()).isEqualTo("fp-1");
        assertThat(incident.machineId()).isEqualTo("lsh-dev");
        assertThat(incident.alert()).containsEntry("alert_name", "HighErrorRate");

        var error = rejected(() -> new IncidentCreate(
            "1bad",
            "svc",
            "host",
            "high",
            "fp",
            null,
            null,
            null
        ));
        assertThat(error.errors()).singleElement()
            .extracting(FieldViolation::path, FieldViolation::reason)
            .containsExactly(
                "source",
                "source must match ^[a-z][a-z0-9_.-]{0,63}$"
            );
    }

    @Test
    void incidentCreateRejectsInvalidSeverityBlankTextAndControlCharacters() {
        var invalidSeverity = rejected(() -> new IncidentCreate(
            "alertmanager",
            "svc",
            "host",
            "fatal",
            "fp",
            null,
            null,
            null
        ));
        assertThat(invalidSeverity.errors().getFirst().reason())
            .isEqualTo(
                "severity must be one of ['critical', 'high', 'info', 'low', 'medium', 'warning']"
            );

        var blankService = rejected(() -> new IncidentCreate(
            "alertmanager",
            "   ",
            "host",
            "high",
            "fp",
            null,
            null,
            null
        ));
        assertThat(blankService.errors().getFirst().reason())
            .isEqualTo("service must not be empty");

        var control = rejected(() -> new IncidentCreate(
            "alertmanager",
            "svc\nname",
            "host",
            "high",
            "fp",
            null,
            null,
            null
        ));
        assertThat(control.errors().getFirst().reason())
            .isEqualTo("service must not contain control characters");
    }

    @Test
    void incidentCreateEnforcesAlertSizeUsingPythonJsonBytes() {
        var accepted = new IncidentCreate(
            "alertmanager",
            "svc",
            "host",
            "high",
            "fp",
            null,
            Map.of("k", "a".repeat(65527)),
            null
        );
        assertThat(accepted.alert()).isNotEmpty();

        var rejectedAlert = rejected(() -> new IncidentCreate(
            "alertmanager",
            "svc",
            "host",
            "high",
            "fp",
            null,
            Map.of("k", "a".repeat(65528)),
            null
        ));
        assertThat(rejectedAlert.errors().getFirst().reason())
            .isEqualTo("alert payload must not exceed 64 KiB");
    }

    @Test
    void ackRequestTrimsOptionalOperatorButRejectsBlank() {
        var ack = new AckRequest("  ack-1 ", " oncall-a ", " looking ");
        assertThat(ack.requestId()).isEqualTo("ack-1");
        assertThat(ack.operator()).isEqualTo("oncall-a");
        assertThat(ack.note()).isEqualTo(" looking ");

        var blankOperator = rejected(() -> new AckRequest("ack-2", "   ", null));
        assertThat(blankOperator.errors().getFirst().reason())
            .isEqualTo("operator must not be empty");
        assertThat(new AckRequest("ack-3", null, null).operator()).isNull();
    }

    @Test
    void approveAndRejectRequestsBindParamsAndResolveActor() {
        var approve = new ApproveRequest(
            " apr-1 ",
            " service.restart ",
            "sha256:" + "a".repeat(64),
            null,
            "",
            " oncall-b ",
            null,
            " ok "
        );
        assertThat(approve.approvalId()).isEqualTo("apr-1");
        assertThat(approve.approvedAction()).isEqualTo("service.restart");
        assertThat(approve.actor()).isEqualTo("oncall-b");
        var blankOperator = new ApproveRequest(
            "apr-1",
            "service.restart",
            "sha256:" + "a".repeat(64),
            null,
            " ",
            "oncall-b",
            null,
            null
        );
        assertThat(blankOperator.actor()).isEmpty();

        var unbound = rejected(() -> new ApproveRequest(
            "apr-1",
            "service.restart",
            null,
            null,
            "oncall",
            null,
            null,
            null
        ));
        assertThat(unbound.errors().getFirst().reason())
            .isEqualTo("Value error, approved_params_hash or approved_params is required");

        var reject = new RejectRequest(" apr-1 ", "", null, "no", null, null);
        assertThat(reject.actor()).isEmpty();
        var rejectWithActor = new RejectRequest(
            "apr-1",
            null,
            " oncall-c ",
            null,
            null,
            null
        );
        assertThat(rejectWithActor.actor()).isEqualTo("oncall-c");
    }

    @Test
    void resolveAndTransitionDefaultsAndNormalization() {
        var resolve = new ResolveRequest(" res-1 ", " oncall ", "fixed", true, null, " note ");
        assertThat(resolve.requestId()).isEqualTo("res-1");
        assertThat(resolve.operator()).isEqualTo("oncall");
        assertThat(resolve.manualClose()).isFalse();
        assertThat(resolve.note()).isEqualTo(" note ");

        var transition = new TransitionRequest(
            " remediating ",
            null,
            " req-1 ",
            null,
            null,
            null,
            null,
            null,
            null,
            null,
            null
        );
        assertThat(transition.targetStatus()).isEqualTo("REMEDIATING");
        assertThat(transition.operator()).isEqualTo("system");
        assertThat(transition.requestId()).isEqualTo("req-1");
        assertThat(transition.details()).isEmpty();
        var blankRequestId = rejected(() -> new TransitionRequest(
            "CLOSED",
            "system",
            "   ",
            null,
            null,
            null,
            null,
            null,
            null,
            null,
            null
        ));
        assertThat(blankRequestId.errors().getFirst().reason())
            .isEqualTo("request_id must not be empty");
    }

    @Test
    void guidanceAllowsNewlinesButRejectsOtherControls() {
        var guidance = new TriageGuidanceRequest(
            " req-1 ",
            " oncall ",
            " line1\nline2\tindented "
        );
        assertThat(guidance.guidance()).isEqualTo("line1\nline2\tindented");
        assertThat(guidance.operator()).isEqualTo("oncall");

        var control = rejected(() -> new TriageGuidanceRequest(
            "req-1",
            null,
            "bad\u0001value"
        ));
        assertThat(control.errors().getFirst().reason())
            .isEqualTo("guidance must not contain control characters");
    }

    @Test
    void dshPiPermissionContractsValidateLiteralsAndDefaults() {
        assertThat(new DshPiPermissionModeRequest("read-only").permissionMode())
            .isEqualTo("read-only");
        var badMode = rejected(() -> new DshPiPermissionModeRequest("admin"));
        assertThat(badMode.errors().getFirst().type()).isEqualTo("literal_error");

        var permission = new DshPiPermissionRequestCreate(
            "  ",
            " session-1 ",
            " tool ",
            "",
            " reason ",
            null
        );
        assertThat(permission.requestId()).isNull();
        assertThat(permission.callId()).isNull();
        assertThat(permission.sessionId()).isEqualTo("session-1");
        assertThat(permission.toolName()).isEqualTo("tool");
        assertThat(permission.reason()).isEqualTo("reason");
        assertThat(permission.ttlSeconds()).isEqualTo(600);

        var badTtl = rejected(() -> new DshPiPermissionRequestCreate(
            null,
            null,
            "tool",
            null,
            null,
            4
        ));
        assertThat(badTtl.errors().getFirst().path()).isEqualTo("ttl_seconds");
        assertThat(new DshPiPermissionDecisionRequest("approved").decision())
            .isEqualTo("approved");
        assertThat(rejected(() -> new DshPiPermissionDecisionRequest("allow"))
            .errors()
            .getFirst()
            .type()).isEqualTo("literal_error");
    }

    @Test
    void executionAndHealthReportsApplyDefaultsAndBounds() {
        var execution = new ExecutionReport(
            " req-1 ",
            " service.restart ",
            " node-1 ",
            true,
            0,
            null,
            "boom",
            10,
            null
        );
        assertThat(execution.requestId()).isEqualTo("req-1");
        assertThat(execution.operator()).isEqualTo("system");
        assertThat(execution.result()).isEmpty();
        var negative = rejected(() -> new ExecutionReport(
            "req-1",
            "action",
            "target",
            true,
            null,
            null,
            null,
            -1,
            null
        ));
        assertThat(negative.errors().getFirst().path()).isEqualTo("duration_ms");
        var missingSuccess = rejected(() -> new HealthCheckReport(
            "req-1",
            "action",
            null,
            null,
            null,
            null
        ));
        assertThat(missingSuccess.errors().getFirst().type()).isEqualTo("missing");
    }

    @Test
    void approvalCreateBindAndCallbackPayloadRules() {
        var approval = new ApprovalCreateRequest(
            null,
            " service.restart ",
            null,
            Map.of("service", "nginx"),
            null,
            null
        );
        assertThat(approval.approvalId()).isNull();
        assertThat(approval.actionKind()).isEqualTo("approval");
        var invalidKind = rejected(() -> new ApprovalCreateRequest(
            null,
            "service.restart",
            "sha256:" + "a".repeat(64),
            null,
            null,
            "Bad-Kind"
        ));
        assertThat(invalidKind.errors().getFirst().type())
            .isEqualTo("string_pattern_mismatch");

        var bind = new BindNotificationActionRequest(" apr-1 ", " action-1 ");
        assertThat(bind.approvalId()).isEqualTo("apr-1");
        assertThat(bind.notificationActionId()).isEqualTo("action-1");

        var callback = new CallbackPayload(
            " INC-1 ",
            " action-1 ",
            " APPROVE ",
            null,
            null,
            null,
            null
        );
        assertThat(callback.incidentId()).isEqualTo("INC-1");
        assertThat(callback.actionId()).isEqualTo("action-1");
        assertThat(callback.decision()).isEqualTo("approve");
    }

    @Test
    void jsonMapperUsesSnakeCaseContractNames() {
        var mapper = JsonMapper.builder().build();
        var json = mapper.writeValueAsString(new AckRequest("req-1", "oncall", null));
        assertThat(json)
            .contains("\"request_id\":\"req-1\"")
            .contains("\"operator\":\"oncall\"")
            .doesNotContain("requestId");
        var parsed = mapper.readValue(
            "{\"request_id\":\"req-2\",\"operator\":\"oncall-2\"}",
            AckRequest.class
        );
        assertThat(parsed.requestId()).isEqualTo("req-2");
        assertThat(parsed.operator()).isEqualTo("oncall-2");
        assertThat(parsed.note()).isNull();
    }
}
