package dev.lanshi.aiops.domain.time;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Instant;
import org.junit.jupiter.api.Test;

class TimestampsTest {

    @Test
    void formatsUtcTimestampsWithMicrosecondPrecisionAndZ() {
        var value = Instant.parse("2026-12-21T08:30:15.123456789Z");
        assertThat(Timestamps.isoformatZ(value))
            .isEqualTo("2026-12-21T08:30:15.123456Z");
        assertThat(Timestamps.isoformatZ(null)).isNull();
    }

    @Test
    void parsesZuluOffsetNaiveAndDateValuesAsUtc() {
        var expected = Instant.parse("2026-12-21T08:30:15.123456Z");
        assertThat(Timestamps.parseDatetime("2026-12-21T08:30:15.123456Z"))
            .isEqualTo(expected);
        assertThat(Timestamps.parseDatetime("2026-12-21T16:30:15.123456+08:00"))
            .isEqualTo(expected);
        assertThat(Timestamps.parseDatetime("2026-12-21T08:30:15.123456"))
            .isEqualTo(expected);
        assertThat(Timestamps.parseDatetime("2026-12-21"))
            .isEqualTo(Instant.parse("2026-12-21T00:00:00Z"));
        assertThat(Timestamps.parseDatetime(null)).isNull();
    }

    @Test
    void rejectsInvalidIsoDatetimeWithOriginalValueInMessage() {
        assertThatThrownBy(() -> Timestamps.parseDatetime("not-a-date"))
            .isInstanceOf(IllegalArgumentException.class)
            .hasMessage("Invalid ISO-8601 datetime: not-a-date");
    }
}
