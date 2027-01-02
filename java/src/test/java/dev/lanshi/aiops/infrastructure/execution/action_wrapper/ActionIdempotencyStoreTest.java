package dev.lanshi.aiops.infrastructure.execution.action_wrapper;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.file.Path;
import java.sql.DriverManager;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class ActionIdempotencyStoreTest {

    @TempDir
    Path tempDir;

    @Test
    void storesOnlyExecutionStateAndPersistsAcrossReopen()
        throws Exception {
        var dbPath = tempDir.resolve("nested/action_state.db");
        var store = new ActionIdempotencyStore(dbPath.toString());
        try {
            try (
                var connection = DriverManager.getConnection(
                    "jdbc:sqlite:" + dbPath
                );
                var statement = connection.createStatement();
                var rows = statement.executeQuery(
                    "SELECT name FROM sqlite_master WHERE type='table' "
                        + "ORDER BY name"
                )
            ) {
                var tables = new HashSet<String>();
                while (rows.next()) {
                    tables.add(rows.getString(1));
                }
                assertThat(tables).containsExactly(
                    "action_executions"
                );
            }

            assertThat(store.begin("key-1", "sha256:test").outcome())
                .isEqualTo(ActionIdempotencyStore.Outcome.NEW);
            assertThat(store.begin("key-1", "sha256:test").outcome())
                .isEqualTo(ActionIdempotencyStore.Outcome.IN_PROGRESS);

            store.finish(
                "key-1",
                "completed",
                Map.of("success", true, "result", Map.of("ok", true)),
                0
            );
            var completed = store.begin("key-1", "sha256:test");
            assertThat(completed.outcome()).isEqualTo(
                ActionIdempotencyStore.Outcome.COMPLETED
            );
            assertThat(completed.exitCode()).isZero();
            assertThat(completed.response()).isNotNull();
            assertThat(completed.response()).containsEntry(
                "success",
                true
            );
            assertThat(store.get("key-1")).isEqualTo(
                completed.response()
            );
        } finally {
            store.close();
        }

        var reopened = new ActionIdempotencyStore(dbPath.toString());
        try {
            assertThat(reopened.begin("key-1", "sha256:test").outcome())
                .isEqualTo(ActionIdempotencyStore.Outcome.COMPLETED);
            assertThat(reopened.delete("key-1")).isTrue();
            assertThat(reopened.delete("key-1")).isFalse();
            assertThat(reopened.begin("key-1", "sha256:test").outcome())
                .isEqualTo(ActionIdempotencyStore.Outcome.NEW);
            reopened.close();
            assertThatThrownBy(() -> reopened.get("key-1"))
                .isInstanceOf(IllegalStateException.class);
        } finally {
            reopened.close();
        }
    }

    @Test
    void failedAndAbortedRowsAreNeverReexecuted() {
        var store = new ActionIdempotencyStore(
            tempDir.resolve("failed.db").toString()
        );
        try {
            store.begin("failed", "hash");
            store.finish(
                "failed",
                "failed",
                Map.of("success", false),
                6
            );
            var decision = store.begin("failed", "hash");
            assertThat(decision.outcome()).isEqualTo(
                ActionIdempotencyStore.Outcome.COMPLETED
            );
            assertThat(decision.exitCode()).isEqualTo(6);
            assertThat(decision.response()).containsEntry(
                "success",
                false
            );
        } finally {
            store.close();
        }
    }

    @Test
    void prunesFinishedRowsButKeepsStaleInProgress() throws Exception {
        var dbPath = tempDir.resolve("prune.db");
        var store = new ActionIdempotencyStore(dbPath.toString());
        var now = Instant.parse("2026-12-25T00:00:00Z");
        var old = "2026-10-26T00:00:00.000000Z";
        try {
            for (var spec : new String[][] {
                {"old-completed", "completed"},
                {"old-failed", "failed"},
                {"old-aborted", "aborted"},
                {"old-in-progress", "in_progress"},
                {"recent-completed", "completed"}
            }) {
                store.begin(spec[0], "sha256:test");
                if (!"in_progress".equals(spec[1])) {
                    store.finish(
                        spec[0],
                        spec[1],
                        Map.of(
                            "ok",
                            "completed".equals(spec[1])
                        ),
                        0
                    );
                }
            }
            try (
                var connection = DriverManager.getConnection(
                    "jdbc:sqlite:" + dbPath
                );
                var update = connection.prepareStatement(
                    "UPDATE action_executions SET updated_at = ? "
                        + "WHERE idempotency_key IN (?, ?, ?, ?)"
                )
            ) {
                update.setString(1, old);
                update.setString(2, "old-completed");
                update.setString(3, "old-failed");
                update.setString(4, "old-aborted");
                update.setString(5, "old-in-progress");
                update.executeUpdate();
            }
            assertThat(store.pruneFinished(30, now)).isEqualTo(3);
            try (
                var connection = DriverManager.getConnection(
                    "jdbc:sqlite:" + dbPath
                );
                var statement = connection.createStatement();
                var rows = statement.executeQuery(
                    "SELECT idempotency_key FROM action_executions"
                )
            ) {
                var remaining = new HashSet<String>();
                while (rows.next()) {
                    remaining.add(rows.getString(1));
                }
                assertThat(remaining).containsExactlyInAnyOrder(
                    "old-in-progress",
                    "recent-completed"
                );
            }
        } finally {
            store.close();
        }
    }

    @Test
    void concurrentBeginAllowsOnlyOneOwner() throws Exception {
        var store = new ActionIdempotencyStore(":memory:");
        var start = new CountDownLatch(1);
        var outcomes = new ArrayList<String>();
        try (var executor = Executors.newVirtualThreadPerTaskExecutor()) {
            var first = executor.submit(() -> {
                start.await();
                return store.begin("race-key", "sha256:race").outcome();
            });
            var second = executor.submit(() -> {
                start.await();
                return store.begin("race-key", "sha256:race").outcome();
            });
            start.countDown();
            outcomes.add(first.get(5, TimeUnit.SECONDS).name());
            outcomes.add(second.get(5, TimeUnit.SECONDS).name());
        } finally {
            store.close();
        }
        assertThat(outcomes).containsExactlyInAnyOrder(
            "NEW",
            "IN_PROGRESS"
        );
    }
}
