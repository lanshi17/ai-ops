package dev.lanshi.aiops.workers.machine;

import dev.lanshi.aiops.infrastructure.integrations.approvals.NotificationTemplates;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

/**
 * Translates machine report findings into stable Incident create payloads.
 */
public final class MachineReportAuditIncidents {

    private static final Set<String> UNREVIEWED_MANIFEST_STATUSES = Set.of(
        "drift",
        "missing",
        "unreadable"
    );

    private MachineReportAuditIncidents() {}

    public static List<Map<String, Object>> build(
        Map<String, Object> report
    ) {
        var machineIdValue = report == null
            ? null
            : report.get("machine_id");
        if (
            !(machineIdValue instanceof String machineId)
                || !MachineHeartbeatClient.MACHINE_ID_PATTERN
                    .matcher(machineId)
                    .matches()
        ) {
            throw new MachineReportException(
                "report machine_id is invalid"
            );
        }
        var generatedAt = report.get("generated_at") instanceof String text
            ? text
            : null;
        var incidents = new ArrayList<Map<String, Object>>();
        if (
            report.get("runtime_bindings") instanceof Map<?, ?> runtime
                && runtime.get("uncovered_references") instanceof List<?> references
        ) {
            for (var rawReference : references) {
                if (!(rawReference instanceof Map<?, ?> reference)) {
                    continue;
                }
                var classification = stringOrDefault(
                    reference.get("inventory_classification"),
                    "unknown"
                );
                var path = stringValue(
                    reference.get("script_path_candidate")
                );
                var sourceType = stringOrDefault(
                    reference.get("source_type"),
                    "unknown"
                );
                var locator = stringValue(
                    NotificationTemplates.firstTruthy(
                        reference.get("unit"),
                        reference.get("file"),
                        ""
                    )
                );
                var key = String.join(
                    "|",
                    "runtime",
                    machineId,
                    sourceType,
                    locator,
                    path,
                    classification
                );
                var alert = new LinkedHashMap<String, Object>();
                alert.put("kind", "runtime_binding_uncovered");
                alert.put("classification", classification);
                alert.put("path", path);
                alert.put("source_type", sourceType);
                alert.put("locator", locator);
                alert.put("directive", reference.get("directive"));
                alert.put(
                    "recommended_action",
                    "Review the systemd/cron reference and remediate or record an "
                        + "owner-approved disposition; this audit did not modify the host."
                );
                add(
                    incidents,
                    machineId,
                    generatedAt,
                    key,
                    Set.of(
                        "managed_drift",
                        "script_not_in_inventory"
                    ).contains(classification)
                        ? "high"
                        : "medium",
                    "ScriptRuntimeReferenceUncovered",
                    alert
                );
            }
        }
        if (report.get("manifest_scripts") instanceof List<?> manifestScripts) {
            for (var rawEntry : manifestScripts) {
                if (!(rawEntry instanceof Map<?, ?> entry)) {
                    continue;
                }
                var status = stringValue(entry.get("status"));
                if (!UNREVIEWED_MANIFEST_STATUSES.contains(status)) {
                    continue;
                }
                var action = stringValue(entry.get("action"));
                var path = stringValue(entry.get("path"));
                var key = String.join(
                    "|",
                    "manifest",
                    machineId,
                    action,
                    path,
                    status
                );
                var alert = new LinkedHashMap<String, Object>();
                alert.put("kind", "manifest_integrity");
                alert.put("status", status);
                alert.put("action", action);
                alert.put("path", path);
                alert.put("reference", entry.get("reference"));
                alert.put("expected_sha256", entry.get("expected_sha256"));
                alert.put("actual_sha256", entry.get("actual_sha256"));
                alert.put(
                    "recommended_action",
                    "Review script integrity, update the manifest only after approval, "
                        + "and block execution until resolved."
                );
                add(
                    incidents,
                    machineId,
                    generatedAt,
                    key,
                    "high",
                    "ScriptManifestIntegrityFailure",
                    alert
                );
            }
        }
        var securityGroups = new TreeMap<
            String,
            SecurityBucket
        >();
        if (report.get("scripts") instanceof List<?> scripts) {
            for (var rawItem : scripts) {
                if (!(rawItem instanceof Map<?, ?> item)) {
                    continue;
                }
                if (!"ignored".equals(item.get("status"))) {
                    continue;
                }
                var category = stringValue(
                    item.get("policy_category")
                );
                if (
                    !"security_blocked".equals(category)
                        && !"runtime_drift".equals(category)
                ) {
                    continue;
                }
                var path = stringValue(item.get("path"));
                var reason = stringValue(item.get("policy_reason"));
                if ("security_blocked".equals(category)) {
                    var sha = item.get("sha256");
                    var group = NotificationTemplates.isTruthy(sha)
                        ? String.valueOf(sha)
                        : path;
                    var bucket = securityGroups.computeIfAbsent(
                        group,
                        key -> new SecurityBucket()
                    );
                    bucket.paths.add(path);
                    if (reason != null && !reason.isEmpty()
                        && (bucket.reason == null || bucket.reason.isEmpty())) {
                        bucket.reason = reason;
                    }
                    if (bucket.sha256 == null) {
                        bucket.sha256 = sha;
                    }
                    continue;
                }
                var key = String.join(
                    "|",
                    "policy",
                    machineId,
                    category,
                    path
                );
                var alert = new LinkedHashMap<String, Object>();
                alert.put("kind", "runtime_drift");
                alert.put("category", category);
                alert.put("path", path);
                alert.put("reason", reason);
                alert.put(
                    "recommended_action",
                    "Review the installed script drift and approved canonical path; "
                        + "remediation requires owner approval."
                );
                add(
                    incidents,
                    machineId,
                    generatedAt,
                    key,
                    "medium",
                    "ScriptRuntimeDrift",
                    alert
                );
            }
        }
        for (var groupKey : securityGroups.keySet()) {
            var bucket = securityGroups.get(groupKey);
            var paths = bucket.paths.stream().sorted().toList();
            var key = String.join(
                "|",
                "policy",
                machineId,
                "security_blocked",
                groupKey
            );
            var alert = new LinkedHashMap<String, Object>();
            alert.put("kind", "security_blocked");
            alert.put("category", "security_blocked");
            alert.put("paths", paths);
            alert.put("sha256", bucket.sha256);
            alert.put(
                "reason",
                NotificationTemplates.truncate(
                    bucket.reason == null ? "" : bucket.reason,
                    500
                )
            );
            alert.put(
                "recommended_action",
                "Rotate/remove hardcoded credentials and review all copies; do not "
                    + "onboard or execute until an owner-approved remediation is verified."
            );
            add(
                incidents,
                machineId,
                generatedAt,
                key,
                "high",
                "ScriptSecurityBlocked",
                alert
            );
        }
        if (
            report.get("secret_scan") instanceof Map<?, ?> scan
                && scan.get("findings") instanceof List<?> findings
        ) {
            var blockedPaths = new LinkedHashSet<String>();
            if (report.get("scripts") instanceof List<?> scripts) {
                for (var rawItem : scripts) {
                    if (
                        rawItem instanceof Map<?, ?> item
                            && "ignored".equals(item.get("status"))
                            && "security_blocked".equals(
                                item.get("policy_category")
                            )
                    ) {
                        blockedPaths.add(
                            stringValue(item.get("path"))
                        );
                    }
                }
            }
            var secretGroups = new TreeMap<
                String,
                List<Map<String, Object>>
            >();
            for (var rawFinding : findings) {
                if (!(rawFinding instanceof Map<?, ?> finding)) {
                    continue;
                }
                var path = stringValue(finding.get("path"));
                if (path.isEmpty() || blockedPaths.contains(path)) {
                    continue;
                }
                var entry = new LinkedHashMap<String, Object>();
                entry.put("line", finding.get("line"));
                entry.put("kind", finding.get("kind"));
                entry.put("key", finding.get("key"));
                entry.put("severity", finding.get("severity"));
                entry.put("fingerprint", finding.get("fingerprint"));
                secretGroups.computeIfAbsent(
                    path,
                    key -> new ArrayList<>()
                ).add(entry);
            }
            for (var path : secretGroups.keySet()) {
                var key = String.join(
                    "|",
                    "secret-scan",
                    machineId,
                    path
                );
                var alert = new LinkedHashMap<String, Object>();
                alert.put("kind", "inline_secret_finding");
                alert.put("path", path);
                alert.put(
                    "findings",
                    List.copyOf(secretGroups.get(path))
                );
                alert.put(
                    "recommended_action",
                    "Rotate the exposed credential, move it to an approved secret "
                        + "store/env reference, and review all copies before onboarding."
                );
                add(
                    incidents,
                    machineId,
                    generatedAt,
                    key,
                    "high",
                    "ScriptSecretFinding",
                    alert
                );
            }
        }
        return incidents;
    }

    private static final class SecurityBucket {

        final Set<String> paths = new LinkedHashSet<>();
        String reason;
        Object sha256;
    }

    private static void add(
        List<Map<String, Object>> incidents,
        String machineId,
        String generatedAt,
        String key,
        String severity,
        String alertName,
        Map<String, Object> alertFields
    ) {
        var alert = new LinkedHashMap<String, Object>();
        alert.put("alert_name", alertName);
        alert.put("machine_id", machineId);
        alert.put("report_generated_at", generatedAt);
        alert.putAll(alertFields);
        var payload = new LinkedHashMap<String, Object>();
        payload.put("source", "script-audit");
        payload.put("service", "script-management");
        payload.put("target", machineId);
        payload.put("machine_id", machineId);
        payload.put("severity", severity);
        payload.put("fingerprint", auditFingerprint(key));
        payload.put("alert", alert);
        if (generatedAt != null && !generatedAt.isEmpty()) {
            payload.put("occurred_at", generatedAt);
        }
        incidents.add(payload);
    }

    private static String auditFingerprint(String key) {
        try {
            var digest = MessageDigest.getInstance("SHA-256")
                .digest(key.getBytes(StandardCharsets.UTF_8));
            return "script-audit-"
                + HexFormat.of().formatHex(digest).substring(0, 32);
        } catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException(
                "SHA-256 is not available",
                exception
            );
        }
    }

    private static String stringValue(Object value) {
        return value == null ? "" : String.valueOf(value);
    }

    private static String stringOrDefault(
        Object value,
        String fallback
    ) {
        if (!NotificationTemplates.isTruthy(value)) {
            return fallback;
        }
        return String.valueOf(value);
    }
}
