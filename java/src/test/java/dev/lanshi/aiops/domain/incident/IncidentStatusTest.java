package dev.lanshi.aiops.domain.incident;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.lanshi.aiops.domain.error.ApiError;
import dev.lanshi.aiops.domain.error.ErrorCode;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

class IncidentStatusTest {

    @Test
    void terminalStatusesMatchTheBaseline() {
        assertThat(IncidentStatus.CLOSED.terminal()).isTrue();
        assertThat(IncidentStatus.SUPPRESSED.terminal()).isTrue();
        for (var status : IncidentStatus.values()) {
            if (status != IncidentStatus.CLOSED && status != IncidentStatus.SUPPRESSED) {
                assertThat(status.terminal()).isFalse();
            }
        }
    }

    @Test
    void allowedTransitionsMatchTheBaseline() {
        assertThat(IncidentStatus.RECEIVED.allowedTransitions())
            .isEqualTo(Set.of(
                IncidentStatus.REMEDIATING,
                IncidentStatus.AI_ANALYZING,
                IncidentStatus.CLOSED,
                IncidentStatus.SUPPRESSED,
                IncidentStatus.FAILED
            ));
        assertThat(IncidentStatus.REMEDIATING.allowedTransitions())
            .isEqualTo(Set.of(
                IncidentStatus.VERIFYING,
                IncidentStatus.AI_ANALYZING,
                IncidentStatus.CLOSED,
                IncidentStatus.FAILED,
                IncidentStatus.ESCALATED,
                IncidentStatus.SUPPRESSED
            ));
        assertThat(IncidentStatus.VERIFYING.allowedTransitions())
            .isEqualTo(Set.of(
                IncidentStatus.CLOSED,
                IncidentStatus.AI_ANALYZING,
                IncidentStatus.FAILED,
                IncidentStatus.ESCALATED
            ));
        assertThat(IncidentStatus.AI_ANALYZING.allowedTransitions())
            .isEqualTo(Set.of(
                IncidentStatus.AWAITING_HUMAN,
                IncidentStatus.REMEDIATING,
                IncidentStatus.CLOSED,
                IncidentStatus.FAILED,
                IncidentStatus.ESCALATED,
                IncidentStatus.SUPPRESSED
            ));
        assertThat(IncidentStatus.AWAITING_HUMAN.allowedTransitions())
            .isEqualTo(Set.of(
                IncidentStatus.REMEDIATING,
                IncidentStatus.AI_ANALYZING,
                IncidentStatus.ESCALATED,
                IncidentStatus.CLOSED,
                IncidentStatus.FAILED,
                IncidentStatus.SUPPRESSED
            ));
        assertThat(IncidentStatus.CLOSED.allowedTransitions()).isEmpty();
        assertThat(IncidentStatus.ESCALATED.allowedTransitions())
            .isEqualTo(Set.of(
                IncidentStatus.CLOSED,
                IncidentStatus.REMEDIATING,
                IncidentStatus.AI_ANALYZING
            ));
        assertThat(IncidentStatus.FAILED.allowedTransitions())
            .isEqualTo(Set.of(
                IncidentStatus.REMEDIATING,
                IncidentStatus.AI_ANALYZING,
                IncidentStatus.ESCALATED,
                IncidentStatus.CLOSED
            ));
        assertThat(IncidentStatus.SUPPRESSED.allowedTransitions()).isEmpty();
    }

    @ParameterizedTest
    @EnumSource(IncidentStatus.class)
    void terminalStatusesCannotTransition(IncidentStatus status) {
        if (!status.terminal()) {
            return;
        }
        assertThat(status.allowedTransitions()).isEmpty();
        for (var target : IncidentStatus.values()) {
            assertThatThrownBy(() -> IncidentStatus.validateTransition(status, target))
                .isInstanceOf(ApiError.class)
                .hasMessageContaining("Cannot transition incident from");
        }
    }

    @Test
    void invalidStatusIsRejectedWithStableErrorCode() {
        assertThatThrownBy(() -> IncidentStatus.fromWire("closed"))
            .isInstanceOfSatisfying(ApiError.class, error -> {
                assertThat(error.code()).isEqualTo(ErrorCode.VALIDATION_ERROR);
                assertThat(error.statusCode()).isEqualTo(422);
                assertThat(error).hasMessage("Unknown incident status: closed");
            });
    }

    @Test
    void invalidTransitionIncludesCurrentAndTargetDetails() {
        assertThatThrownBy(() ->
            IncidentStatus.validateTransition(IncidentStatus.CLOSED, IncidentStatus.REMEDIATING)
        ).isInstanceOfSatisfying(ApiError.class, error -> {
            assertThat(error.code()).isEqualTo(ErrorCode.INVALID_STATE_TRANSITION);
            assertThat(error.statusCode()).isEqualTo(409);
            assertThat(error.details()).isEqualTo(
                Map.of("current", "CLOSED", "target", "REMEDIATING")
            );
        });
    }

    @ParameterizedTest
    @EnumSource(IncidentStatus.class)
    void everyStatusRoundTripsThroughWireValue(IncidentStatus status) {
        assertThat(IncidentStatus.fromWire(status.name())).isEqualTo(status);
    }
}
