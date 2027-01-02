package dev.lanshi.aiops.infrastructure.execution.runners;

import dev.lanshi.aiops.infrastructure.security.Redactor;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.function.Function;
import java.util.function.Supplier;
import java.util.regex.Pattern;

/**
 * Shared runner validation, redaction, logical timeout and shell-quoting
 * primitives.
 */
public final class RunnerSupport {

    private static final Pattern HOST = Pattern.compile(
        "^[A-Za-z0-9][A-Za-z0-9_.:-]{0,254}$"
    );
    private static final Pattern SERVICE = Pattern.compile(
        "^[A-Za-z0-9][A-Za-z0-9_.@:-]{0,127}$"
    );
    private static final Pattern CONTAINER = Pattern.compile(
        "^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$"
    );
    private static final Pattern K8S_NAME = Pattern.compile(
        "^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$"
    );
    private static final Pattern SHELL_SAFE = Pattern.compile(
        "^[A-Za-z0-9_@%+=:,./-]+$"
    );

    private RunnerSupport() {}

    public static void ensureAllowed(
        String value,
        Set<String> allowed,
        String kind
    ) {
        if (!allowed.contains(value)) {
            var details = new LinkedHashMap<String, Object>();
            details.put("kind", kind);
            throw new RunnerError(
                "RUNNER_FORBIDDEN_TARGET",
                kind + " is not in the allowlist",
                null,
                details
            );
        }
    }

    public static String validateHost(String value) {
        if (value == null || !HOST.matcher(value).matches()) {
            throw new RunnerError(
                "RUNNER_INVALID_TARGET",
                "Invalid host target"
            );
        }
        return value;
    }

    public static String validateService(String value) {
        if (value == null || !SERVICE.matcher(value).matches()) {
            throw new RunnerError(
                "RUNNER_INVALID_TARGET",
                "Invalid service name"
            );
        }
        return value;
    }

    public static String validateContainer(String value) {
        if (value == null || !CONTAINER.matcher(value).matches()) {
            throw new RunnerError(
                "RUNNER_INVALID_TARGET",
                "Invalid container name"
            );
        }
        return value;
    }

    public static String validateK8sName(String value, String kind) {
        if (
            value == null
                || value.length() > 253
                || !K8S_NAME.matcher(value).matches()
        ) {
            throw new RunnerError(
                "RUNNER_INVALID_TARGET",
                "Invalid Kubernetes " + kind
            );
        }
        return value;
    }

    public static String cleanOutput(Object value, int limit) {
        if (value == null) {
            return "";
        }
        String text;
        if (value instanceof byte[] bytes) {
            text = new String(bytes, StandardCharsets.UTF_8);
        } else {
            text = String.valueOf(value);
        }
        return Redactor.redactText(text, limit);
    }

    public static String cleanOutput(Object value) {
        return cleanOutput(value, 2048);
    }

    public static String shellQuote(String value) {
        if (value.isEmpty()) {
            return "''";
        }
        if (SHELL_SAFE.matcher(value).matches()) {
            return value;
        }
        return "'" + value.replace("'", "'\"'\"'") + "'";
    }

    public static <T> T runWithTimeout(
        Supplier<T> task,
        double timeoutSeconds,
        String operation
    ) {
        if (timeoutSeconds <= 0) {
            throw new RunnerError(
                "RUNNER_TIMEOUT",
                operation + " timed out"
            );
        }
        var executor = Executors.newVirtualThreadPerTaskExecutor();
        try {
            var future = executor.submit(task::get);
            try {
                return future.get(
                    Math.max(
                        1L,
                        (long) Math.ceil(timeoutSeconds * 1_000_000_000.0)
                    ),
                    TimeUnit.NANOSECONDS
                );
            } catch (TimeoutException exception) {
                future.cancel(true);
                throw new RunnerError(
                    "RUNNER_TIMEOUT",
                    operation + " timed out"
                );
            } catch (InterruptedException exception) {
                Thread.currentThread().interrupt();
                future.cancel(true);
                throw new RunnerError(
                    "RUNNER_COMMAND_FAILED",
                    operation + " interrupted"
                );
            } catch (ExecutionException exception) {
                var cause = exception.getCause();
                if (cause instanceof RuntimeException runtime) {
                    throw runtime;
                }
                if (cause instanceof Error error) {
                    throw error;
                }
                throw new RunnerClientException(
                    500,
                    operation + " failed",
                    cause
                );
            }
        } finally {
            executor.shutdownNow();
        }
    }

    public static boolean fnmatchCase(String value, String pattern) {
        var regex = new StringBuilder("^");
        for (int index = 0; index < pattern.length(); index++) {
            char character = pattern.charAt(index);
            switch (character) {
                case '*' -> regex.append(".*");
                case '?' -> regex.append('.');
                case '[' -> {
                    int close = pattern.indexOf(']', index + 1);
                    if (close < 0) {
                        regex.append("\\[");
                    } else {
                        regex.append(pattern, index, close + 1);
                        index = close;
                    }
                }
                case '.', '\\', '+', '(', ')', '{', '}', '^', '$', '|' ->
                    regex.append('\\').append(character);
                default -> regex.append(character);
            }
        }
        regex.append('$');
        return value.matches(regex.toString());
    }

    public static <T> T classifyClientCall(
        Supplier<T> action,
        double timeoutSeconds,
        String operation,
        Function<RuntimeException, RunnerError> classifier
    ) {
        try {
            return runWithTimeout(action, timeoutSeconds, operation);
        } catch (RunnerError error) {
            throw error;
        } catch (RuntimeException exception) {
            throw classifier.apply(exception);
        }
    }

    public static int statusCode(Throwable exception) {
        if (exception instanceof RunnerClientException client) {
            return client.statusCode();
        }
        return -1;
    }

    public static boolean nameContains(
        Throwable exception,
        String token
    ) {
        return exception
            .getClass()
            .getSimpleName()
            .toLowerCase(java.util.Locale.ROOT)
            .contains(token);
    }
}
