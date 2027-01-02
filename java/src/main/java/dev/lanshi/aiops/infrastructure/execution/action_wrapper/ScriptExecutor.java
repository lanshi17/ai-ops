package dev.lanshi.aiops.infrastructure.execution.action_wrapper;

import java.nio.file.Path;
import java.util.List;
import java.util.Map;

/**
 * Executes a manifest-declared script with fixed argv and optional digest
 * verification.
 */
public interface ScriptExecutor {

    Map<String, Object> run(
        Path scriptPath,
        List<String> args,
        double timeoutSeconds,
        String expectedSha256
    );
}
