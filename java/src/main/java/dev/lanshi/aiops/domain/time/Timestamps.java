package dev.lanshi.aiops.domain.time;

import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.time.temporal.ChronoUnit;

/**
 * UTC time helpers shared by the domain and contracts layers.
 */
public final class Timestamps {

    private static final DateTimeFormatter ISO_MICROS_UTC =
        DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss.SSSSSS'Z'")
            .withZone(ZoneOffset.UTC);

    private Timestamps() {}

    public static Instant utcNow() {
        return Instant.now().truncatedTo(ChronoUnit.MICROS);
    }

    public static String isoformatZ(Instant value) {
        if (value == null) {
            return null;
        }
        return ISO_MICROS_UTC.format(value.truncatedTo(ChronoUnit.MICROS));
    }

    public static Instant parseDatetime(String value) {
        if (value == null) {
            return null;
        }
        var text = value.trim();
        if (text.endsWith("Z")) {
            text = text.substring(0, text.length() - 1) + "+00:00";
        }
        if (text.length() > 10 && text.charAt(10) == ' ') {
            text = text.substring(0, 10) + "T" + text.substring(11);
        }
        try {
            return OffsetDateTime.parse(text).toInstant();
        } catch (DateTimeParseException ignored) {
            try {
                return LocalDateTime.parse(text).toInstant(ZoneOffset.UTC);
            } catch (DateTimeParseException ignoredAgain) {
                try {
                    return LocalDate.parse(text).atStartOfDay(ZoneOffset.UTC).toInstant();
                } catch (DateTimeParseException ignoredThird) {
                    throw new IllegalArgumentException(
                        "Invalid ISO-8601 datetime: " + value,
                        ignoredThird
                    );
                }
            }
        }
    }
}
