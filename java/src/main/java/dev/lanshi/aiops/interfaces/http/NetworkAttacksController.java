package dev.lanshi.aiops.interfaces.http;

import dev.lanshi.aiops.application.identity.RolePolicy;
import dev.lanshi.aiops.application.incident.IncidentService;
import dev.lanshi.aiops.application.network.NetworkSecurityService;
import dev.lanshi.aiops.contracts.IncidentCreate;
import dev.lanshi.aiops.contracts.NetworkAttackReportCreate;
import dev.lanshi.aiops.contracts.NetworkBlockRuleCreate;
import dev.lanshi.aiops.contracts.NetworkSecurityEventCreate;
import dev.lanshi.aiops.contracts.NetworkSecurityEventStatusRequest;
import dev.lanshi.aiops.contracts.ValidationException;
import dev.lanshi.aiops.domain.error.ApiError;
import dev.lanshi.aiops.domain.error.ErrorCode;
import dev.lanshi.aiops.domain.time.Timestamps;
import dev.lanshi.aiops.infrastructure.config.Settings;
import dev.lanshi.aiops.infrastructure.json.JsonCodec;
import jakarta.servlet.http.HttpServletRequest;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * Daily network attack report ingestion and aggregation endpoints.
 */
@RestController
public final class NetworkAttacksController {

    private final RequestAuthenticator authenticator;
    private final NetworkSecurityService networkService;
    private final IncidentService incidentService;
    private final Settings settings;
    private final JsonCodec codec;

    public NetworkAttacksController(
        Settings settings,
        RequestAuthenticator authenticator,
        NetworkSecurityService networkService,
        IncidentService incidentService,
        JsonCodec codec
    ) {
        this.settings = settings;
        this.authenticator = authenticator;
        this.networkService = networkService;
        this.incidentService = incidentService;
        this.codec = codec;
    }

    @PostMapping("/api/v1/webhooks/network-security")
    public ResponseEntity<Map<String, Object>> networkSecurityWebhook(
        HttpServletRequest request
    ) throws IOException {
        authenticator.authenticateWebhook(request);
        var raw = request.getInputStream().readAllBytes();
        if (raw.length > settings.maxRequestBytes()) {
            throw new ApiError(
                ErrorCode.REQUEST_TOO_LARGE,
                "Network security webhook body exceeds configured limit"
            );
        }
        Object payload;
        try {
            payload = codec.parse(new String(raw, StandardCharsets.UTF_8));
        } catch (RuntimeException exception) {
            throw new ApiError(
                ErrorCode.WEBHOOK_INVALID,
                "Network security webhook body is not valid JSON"
            );
        }
        var normalized = normalizeWebhook(payload);
        var requestId = RequestIdResolver.fromRequest(request);
        int created = 0;
        int deduplicated = 0;
        int incidentsCreated = 0;
        var results = new ArrayList<Map<String, Object>>();
        for (var item : normalized) {
            var result = networkService.ingestEvent(
                item,
                "webhook",
                "webhook",
                "system",
                requestId
            );
            boolean itemCreated = Boolean.TRUE.equals(result.get("created"));
            boolean itemDuplicate = Boolean.TRUE.equals(result.get("duplicate"));
            if (itemCreated) {
                created++;
            }
            if (itemDuplicate) {
                deduplicated++;
            }
            @SuppressWarnings("unchecked")
            var event = new LinkedHashMap<String, Object>(
                (Map<String, Object>) result.get("event")
            );
            String incidentId = event.get("incident_id") instanceof String id
                ? id
                : null;
            Map<String, Object> incidentError = null;
            if (
                itemCreated
                    && Boolean.TRUE.equals(item.createIncident())
                    && (
                        "critical".equals(item.severity())
                            || "high".equals(item.severity())
                    )
            ) {
                var linked = createIncidentForEvent(
                    event,
                    requestId,
                    null,
                    "webhook",
                    "system"
                );
                if (linked.incidentId() != null) {
                    incidentId = linked.incidentId();
                    if (linked.created()) {
                        incidentsCreated++;
                    }
                }
                incidentError = linked.error();
                if (incidentId != null && incidentError == null) {
                    event = new LinkedHashMap<>(
                        networkService.getEvent(
                            String.valueOf(event.get("event_id"))
                        )
                    );
                    result.put("event", event);
                }
            }
            var entry = new LinkedHashMap<>(result);
            entry.put("incident_id", incidentId);
            entry.put(
                "incident_created",
                incidentId != null && incidentError == null
            );
            if (incidentError != null) {
                entry.put("incident_error", incidentError);
            }
            results.add(entry);
        }
        var body = new LinkedHashMap<String, Object>();
        body.put("source", "network-security");
        body.put("normalized", normalized.size());
        body.put("created", created);
        body.put("deduplicated", deduplicated);
        body.put("incidents_created", incidentsCreated);
        body.put("events", results);
        return ResponseEntity.status(created > 0 ? 201 : 200).body(body);
    }

    private List<NetworkSecurityEventCreate> normalizeWebhook(Object payload) {
        int size;
        try {
            size = codec.write(payload).getBytes(StandardCharsets.UTF_8).length;
        } catch (RuntimeException exception) {
            throw new ApiError(
                ErrorCode.WEBHOOK_INVALID,
                "Network security webhook payload is not JSON-serializable"
            );
        }
        if (size > 262144) {
            throw new ApiError(
                ErrorCode.WEBHOOK_INVALID,
                "Network security webhook payload exceeds size limit",
                Map.of("max_bytes", 262144)
            );
        }
        if (!(payload instanceof Map<?, ?> rawPayload)) {
            throw new ApiError(
                ErrorCode.WEBHOOK_INVALID,
                "Network security webhook payload must be a JSON object"
            );
        }
        var map = new LinkedHashMap<String, Object>();
        rawPayload.forEach((key, value) -> map.put(String.valueOf(key), value));
        if (map.containsKey("schema_version")) {
            var version = map.get("schema_version");
            if (
                !(version instanceof Number number)
                    || number.intValue() != 1
                    || number instanceof Double
                    || number instanceof Float
            ) {
                throw new ApiError(
                    ErrorCode.WEBHOOK_INVALID,
                    "Network security webhook schema_version must be 1"
                );
            }
        }
        var unknown = new java.util.TreeSet<String>();
        for (var key : map.keySet()) {
            if (!List.of("schema_version", "sensor", "events", "source").contains(key)) {
                unknown.add(key);
            }
        }
        if (!unknown.isEmpty()) {
            throw new ApiError(
                ErrorCode.WEBHOOK_INVALID,
                "Network security webhook contains unknown fields",
                Map.of("unknown", List.copyOf(unknown))
            );
        }
        if (!(map.get("sensor") instanceof String sensor) || sensor.isBlank()) {
            throw new ApiError(
                ErrorCode.WEBHOOK_INVALID,
                "Network security webhook requires sensor"
            );
        }
        if (!(map.get("events") instanceof List<?> events) || events.isEmpty()) {
            throw new ApiError(
                ErrorCode.WEBHOOK_INVALID,
                "Network security webhook requires a non-empty events array"
            );
        }
        if (events.size() > 100) {
            throw new ApiError(
                ErrorCode.WEBHOOK_INVALID,
                "Too many events in one network security webhook payload",
                Map.of("max_events", 100)
            );
        }
        var normalized = new ArrayList<NetworkSecurityEventCreate>();
        for (int index = 0; index < events.size(); index++) {
            var item = events.get(index);
            if (!(item instanceof Map<?, ?> rawItem)) {
                throw new ApiError(
                    ErrorCode.WEBHOOK_INVALID,
                    "Each network security webhook event must be an object",
                    Map.of("index", index)
                );
            }
            var merged = new LinkedHashMap<String, Object>();
            rawItem.forEach((key, value) -> merged.put(String.valueOf(key), value));
            merged.putIfAbsent("sensor", sensor.strip());
            merged.putIfAbsent("create_incident", true);
            try {
                normalized.add(
                    codec.convert(merged, NetworkSecurityEventCreate.class)
                );
            } catch (RuntimeException exception) {
                var errors = new ArrayList<Map<String, Object>>();
                Throwable cause = exception;
                while (cause != null && errors.isEmpty()) {
                    if (
                        cause instanceof dev.lanshi.aiops.contracts.ValidationException validation
                    ) {
                        for (var violation : validation.errors().subList(
                            0,
                            Math.min(10, validation.errors().size())
                        )) {
                            errors.add(
                                mapOf(
                                    "path",
                                    violation.path(),
                                    "reason",
                                    violation.reason()
                                )
                            );
                        }
                    }
                    cause = cause.getCause();
                }
                if (errors.isEmpty()) {
                    errors.add(
                        mapOf(
                            "path",
                            "event",
                            "reason",
                            exception.getMessage() == null
                                ? "invalid"
                                : exception.getMessage()
                        )
                    );
                }
                throw new ApiError(
                    ErrorCode.WEBHOOK_INVALID,
                    "Network security webhook event failed validation",
                    mapOf("index", index, "errors", errors)
                );
            }
        }
        return normalized;
    }

    @PostMapping("/api/v1/machines/{machineId}/network-attacks")
    public ResponseEntity<Map<String, Object>> recordAttackReport(
        @PathVariable String machineId,
        @RequestBody NetworkAttackReportCreate payload,
        HttpServletRequest request
    ) {
        var principal = authenticator.authenticate(request);
        RolePolicy.requireRole(principal, "operator");
        RolePolicy.requireMachineAccess(principal, machineId);
        var result = networkService.recordAttackReport(
            machineId,
            payload,
            principal.username(),
            principal.role(),
            RequestIdResolver.fromRequest(request)
        );
        boolean created =
            ((Number) result.getOrDefault("daily_created", 0)).longValue() > 0
                || ((Number) result.getOrDefault("events_created", 0)).longValue() > 0;
        return ResponseEntity.status(created ? 201 : 200).body(result);
    }

    @GetMapping("/api/v1/machines/{machineId}/network-attacks")
    public Map<String, Object> getMachineAttacks(
        @PathVariable String machineId,
        @RequestParam(defaultValue = "7") int days,
        @RequestParam(defaultValue = "200") int limit,
        @RequestParam(defaultValue = "0") int offset,
        HttpServletRequest request
    ) {
        var principal = authenticator.authenticate(request);
        RolePolicy.requireMachineAccess(principal, machineId);
        validateRange(days, 1, 31, "days");
        validateRange(limit, 1, 200, "limit");
        validateOffset(offset);
        return networkService.listAttackStats(
            RolePolicy.machineScope(principal),
            machineId,
            days,
            limit,
            offset
        );
    }

    @GetMapping("/api/v1/network-security/attacks")
    public Map<String, Object> listAttackStats(
        @RequestParam(name = "machine_id", required = false) String machineId,
        @RequestParam(defaultValue = "7") int days,
        @RequestParam(defaultValue = "200") int limit,
        @RequestParam(defaultValue = "0") int offset,
        HttpServletRequest request
    ) {
        var principal = authenticator.authenticate(request);
        if (machineId != null && !machineId.isBlank()) {
            RolePolicy.requireMachineAccess(principal, machineId);
        }
        validateRange(days, 1, 31, "days");
        validateRange(limit, 1, 200, "limit");
        validateOffset(offset);
        return networkService.listAttackStats(
            RolePolicy.machineScope(principal),
            machineId == null || machineId.isBlank() ? null : machineId,
            days,
            limit,
            offset
        );
    }

    @GetMapping("/api/v1/network-security/events")
    public Map<String, Object> listEvents(
        @RequestParam(required = false) String severity,
        @RequestParam(required = false) String status,
        @RequestParam(required = false) String sensor,
        @RequestParam(required = false) String source,
        @RequestParam(name = "machine_id", required = false) String machineId,
        @RequestParam(name = "from", required = false) String from,
        @RequestParam(name = "to", required = false) String to,
        @RequestParam(defaultValue = "50") int limit,
        @RequestParam(defaultValue = "0") int offset,
        HttpServletRequest request
    ) {
        var principal = authenticator.authenticate(request);
        if (machineId != null && !machineId.isBlank()) {
            RolePolicy.requireMachineAccess(principal, machineId);
        }
        validateRange(limit, 1, 200, "limit");
        validateOffset(offset);
        return networkService.listEvents(
            blankToNull(severity),
            blankToNull(status),
            blankToNull(sensor),
            blankToNull(source),
            blankToNull(machineId),
            RolePolicy.machineScope(principal),
            parseInstant(from, "from"),
            parseInstant(to, "to"),
            limit,
            offset
        );
    }

    @PostMapping("/api/v1/network-security/events")
    public ResponseEntity<Map<String, Object>> createEvent(
        @RequestBody NetworkSecurityEventCreate payload,
        HttpServletRequest request
    ) {
        var principal = authenticator.authenticate(request);
        RolePolicy.requireRole(principal, "operator");
        var scope = RolePolicy.machineScope(principal);
        if (scope != null) {
            if (
                payload.machineId() == null
                    || payload.machineId().isEmpty()
            ) {
                throw new ApiError(
                    ErrorCode.FORBIDDEN,
                    "Machine-scoped user requires a network event assigned to a machine in scope"
                );
            }
            RolePolicy.requireMachineAccess(principal, payload.machineId());
        }
        var requestId = RequestIdResolver.fromRequest(request);
        var result = networkService.ingestEvent(
            payload,
            "manual",
            principal.username(),
            principal.role(),
            requestId
        );
        @SuppressWarnings("unchecked")
        var event = new LinkedHashMap<String, Object>(
            (Map<String, Object>) result.get("event")
        );
        String incidentId = event.get("incident_id") instanceof String id
            ? id
            : null;
        Map<String, Object> incidentError = null;
        boolean incidentCreated = false;
        boolean created = Boolean.TRUE.equals(result.get("created"));
        if (
            created
                && Boolean.TRUE.equals(payload.createIncident())
                && (
                    "critical".equals(payload.severity())
                        || "high".equals(payload.severity())
                )
        ) {
            var linked = createIncidentForEvent(
                event,
                requestId,
                scope,
                principal.username(),
                principal.role()
            );
            if (linked.incidentId() != null) {
                incidentId = linked.incidentId();
            }
            incidentError = linked.error();
            incidentCreated = linked.created();
            if (incidentId != null && incidentError == null) {
                event = new LinkedHashMap<>(
                    networkService.getEvent(String.valueOf(event.get("event_id")))
                );
                result.put("event", event);
            }
        }
        result.put("incident_id", incidentId);
        result.put("incident_created", incidentCreated);
        if (incidentError != null) {
            result.put("incident_error", incidentError);
        }
        return ResponseEntity.status(created ? 201 : 200).body(result);
    }

    @GetMapping("/api/v1/network-security/events/{eventId}")
    public Map<String, Object> getEvent(
        @PathVariable String eventId,
        HttpServletRequest request
    ) {
        var principal = authenticator.authenticate(request);
        var event = networkService.getEvent(eventId);
        requireEventScope(principal, event, eventId);
        return event;
    }

    @PostMapping("/api/v1/network-security/events/{eventId}/status")
    public Map<String, Object> updateEventStatus(
        @PathVariable String eventId,
        @RequestBody NetworkSecurityEventStatusRequest payload,
        HttpServletRequest request
    ) {
        var principal = authenticator.authenticate(request);
        RolePolicy.requireRole(principal, "operator");
        var event = networkService.getEvent(eventId);
        requireEventScope(principal, event, eventId);
        return networkService.updateEventStatus(
            eventId,
            payload,
            principal.username(),
            principal.role(),
            RequestIdResolver.fromRequest(request)
        );
    }

    @PostMapping("/api/v1/network-security/blocklist")
    public ResponseEntity<Map<String, Object>> createBlockRule(
        @RequestBody NetworkBlockRuleCreate payload,
        HttpServletRequest request
    ) {
        var principal = authenticator.authenticate(request);
        RolePolicy.requireRole(principal, "operator");
        return ResponseEntity.status(201).body(
            networkService.createBlockRule(
                payload,
                principal.username(),
                principal.role(),
                RequestIdResolver.fromRequest(request),
                RolePolicy.machineScope(principal)
            )
        );
    }

    @GetMapping("/api/v1/network-security/blocklist")
    public Map<String, Object> listBlockRules(
        @RequestParam(required = false) String status,
        @RequestParam(required = false) String indicator,
        @RequestParam(defaultValue = "50") int limit,
        @RequestParam(defaultValue = "0") int offset,
        HttpServletRequest request
    ) {
        var principal = authenticator.authenticate(request);
        validateRange(limit, 1, 200, "limit");
        validateOffset(offset);
        return networkService.listBlockRules(status, indicator, limit, offset);
    }

    @GetMapping("/api/v1/network-security/blocklist/{ruleId}")
    public Map<String, Object> getBlockRule(
        @PathVariable String ruleId,
        HttpServletRequest request
    ) {
        authenticator.authenticate(request);
        return networkService.getBlockRule(ruleId);
    }

    @PostMapping("/api/v1/network-security/blocklist/{ruleId}/approve")
    public Map<String, Object> approveBlockRule(
        @PathVariable String ruleId,
        HttpServletRequest request
    ) {
        var principal = authenticator.authenticate(request);
        RolePolicy.requireRole(principal, "admin");
        return networkService.approveBlockRule(
            ruleId,
            principal.username(),
            principal.role(),
            RequestIdResolver.fromRequest(request)
        );
    }

    @PostMapping("/api/v1/network-security/blocklist/{ruleId}/revoke")
    public Map<String, Object> revokeBlockRule(
        @PathVariable String ruleId,
        HttpServletRequest request
    ) {
        var principal = authenticator.authenticate(request);
        RolePolicy.requireRole(principal, "admin");
        return networkService.revokeBlockRule(
            ruleId,
            principal.username(),
            principal.role(),
            RequestIdResolver.fromRequest(request)
        );
    }

    @GetMapping("/api/v1/network-security/overview")
    public Map<String, Object> overview(HttpServletRequest request) {
        var principal = authenticator.authenticate(request);
        return networkService.overview(RolePolicy.machineScope(principal));
    }

    @GetMapping("/api/v1/network-security/exposure")
    public Map<String, Object> listExposure(
        @RequestParam(defaultValue = "50") int limit,
        @RequestParam(defaultValue = "0") int offset,
        HttpServletRequest request
    ) {
        var principal = authenticator.authenticate(request);
        validateRange(limit, 1, 200, "limit");
        validateOffset(offset);
        return networkService.listExposure(
            RolePolicy.machineScope(principal),
            limit,
            offset
        );
    }

    @GetMapping("/api/v1/network-security/exposure/{machineId}")
    public Map<String, Object> getExposure(
        @PathVariable String machineId,
        HttpServletRequest request
    ) {
        var principal = authenticator.authenticate(request);
        RolePolicy.requireMachineAccess(principal, machineId);
        return networkService.getExposure(machineId);
    }

    @GetMapping("/api/v1/network-security/findings")
    public Map<String, Object> listFindings(
        @RequestParam(name = "machine_id", required = false) String machineId,
        @RequestParam(required = false) String severity,
        @RequestParam(required = false) String kind,
        @RequestParam(defaultValue = "50") int limit,
        @RequestParam(defaultValue = "0") int offset,
        HttpServletRequest request
    ) {
        var principal = authenticator.authenticate(request);
        if (machineId != null && !machineId.isBlank()) {
            RolePolicy.requireMachineAccess(principal, machineId);
        }
        validateRange(limit, 1, 200, "limit");
        validateOffset(offset);
        return networkService.listFindings(
            RolePolicy.machineScope(principal),
            blankToNull(machineId),
            blankToNull(severity),
            blankToNull(kind),
            limit,
            offset
        );
    }

    @GetMapping("/api/v1/network-security/machines/{machineId}/drift")
    public Map<String, Object> getDrift(
        @PathVariable String machineId,
        @RequestParam(name = "from_snapshot_id", required = false) Long fromSnapshotId,
        @RequestParam(name = "to_snapshot_id", required = false) Long toSnapshotId,
        HttpServletRequest request
    ) {
        var principal = authenticator.authenticate(request);
        RolePolicy.requireMachineAccess(principal, machineId);
        if (
            (fromSnapshotId != null && fromSnapshotId < 1)
                || (toSnapshotId != null && toSnapshotId < 1)
        ) {
            throw new ValidationException(
                "from_snapshot_id",
                "Input should be greater than or equal to 1",
                "greater_than_equal"
            );
        }
        return networkService.getDrift(
            machineId,
            fromSnapshotId,
            toSnapshotId
        );
    }

    private void requireEventScope(
        dev.lanshi.aiops.application.identity.Principal principal,
        Map<String, Object> event,
        String eventId
    ) {
        var scope = RolePolicy.machineScope(principal);
        if (scope != null && !scope.contains(event.get("machine_id"))) {
            throw new ApiError(
                ErrorCode.FORBIDDEN,
                "Network security event is outside the user's machine scope",
                Map.of("event_id", eventId)
            );
        }
    }

    private record IncidentLink(
        String incidentId,
        Map<String, Object> error,
        boolean created
    ) {}

    private IncidentLink createIncidentForEvent(
        Map<String, Object> event,
        String requestId,
        List<String> scope,
        String actor,
        String actorRole
    ) {
        var eventId = String.valueOf(event.get("event_id"));
        var srcIp = event.get("src_ip");
        var dstIp = event.get("dst_ip");
        var dstPort = event.get("dst_port");
        var labels = new LinkedHashMap<String, Object>();
        labels.put("source", "network-security");
        labels.put(
            "sensor",
            event.get("sensor") == null
                ? "network-security"
                : String.valueOf(event.get("sensor"))
        );
        labels.put(
            "event_type",
            event.get("event_type") == null
                ? "network-security-event"
                : String.valueOf(event.get("event_type"))
        );
        if (srcIp instanceof String text && !text.isEmpty()) {
            labels.put("src_ip", text);
        }
        if (dstIp instanceof String text && !text.isEmpty()) {
            labels.put("dst_ip", text);
        }
        if (dstPort != null) {
            labels.put("dst_port", String.valueOf(dstPort));
        }
        if (event.get("protocol") instanceof String protocol && !protocol.isEmpty()) {
            labels.put("protocol", protocol);
        }
        if (event.get("machine_id") instanceof String machine && !machine.isEmpty()) {
            labels.put("machine_id", machine);
        }
        var alert = new LinkedHashMap<String, Object>();
        alert.put("alert_name", event.get("event_type"));
        alert.put("status", "firing");
        alert.put("event_id", eventId);
        alert.put("external_id", event.get("external_id"));
        alert.put("sensor", event.get("sensor"));
        alert.put("action", event.get("action"));
        alert.put("rule_id", event.get("rule_id"));
        alert.put("labels", labels);
        alert.put("occurred_at", event.get("occurred_at"));
        Instant occurredAt = null;
        if (event.get("occurred_at") instanceof String text && !text.isBlank()) {
            try {
                occurredAt = Timestamps.parseDatetime(text);
            } catch (IllegalArgumentException ignored) {
                occurredAt = null;
            }
        }
        var target = event.get("target") instanceof String text && !text.isEmpty()
            ? text
            : srcIp instanceof String src && !src.isEmpty()
                ? src
                : dstIp instanceof String dst && !dst.isEmpty()
                    ? dst
                    : "unknown";
        var service = event.get("sensor") instanceof String sensor
            && !sensor.isEmpty()
            ? sensor
            : "network-security";
        var machineId = event.get("machine_id") instanceof String machine
            && !machine.isEmpty()
            ? machine
            : null;
        try {
            var payload = new IncidentCreate(
                "network-security",
                truncate(service, 256),
                truncate(target, 256),
                String.valueOf(event.get("severity")),
                truncate("netsec-" + event.get("fingerprint"), 256),
                machineId,
                alert,
                occurredAt
            );
            var result = incidentService.createIncident(
                payload,
                requestId,
                scope
            );
            var incidentId = result.body().get("incident_id") instanceof String id
                ? id
                : null;
            if (incidentId == null) {
                return new IncidentLink(
                    null,
                    Map.of(
                        "code",
                        "INCIDENT_LINK_FAILED",
                        "message",
                        "Incident response did not include an incident_id"
                    ),
                    false
                );
            }
            try {
                networkService.attachIncident(
                    eventId,
                    incidentId,
                    actor,
                    actorRole,
                    requestId
                );
                return new IncidentLink(
                    incidentId,
                    null,
                    result.statusCode() == 201
                );
            } catch (ApiError error) {
                return new IncidentLink(
                    incidentId,
                    Map.of("code", error.code().name(), "message", error.getMessage()),
                    result.statusCode() == 201
                );
            }
        } catch (ApiError error) {
            return new IncidentLink(
                null,
                Map.of("code", error.code().name(), "message", error.getMessage()),
                false
            );
        }
    }

    private static String truncate(String value, int maxLength) {
        return value.length() <= maxLength ? value : value.substring(0, maxLength);
    }

    private static void validateRange(
        int value,
        int min,
        int max,
        String field
    ) {
        if (value < min || value > max) {
            throw new ValidationException(
                field,
                "Input should be between " + min + " and " + max,
                "greater_than_equal"
            );
        }
    }

    private static void validateOffset(int offset) {
        if (offset < 0) {
            throw new ValidationException(
                "offset",
                "Input should be greater than or equal to 0",
                "greater_than_equal"
            );
        }
    }

    private static String blankToNull(String value) {
        return value == null || value.isBlank() ? null : value;
    }

    private static Instant parseInstant(String value, String field) {
        if (value == null || value.isBlank()) {
            return null;
        }
        try {
            return Timestamps.parseDatetime(value);
        } catch (IllegalArgumentException exception) {
            throw new ValidationException(
                field,
                "Input should be a valid datetime",
                "datetime_parsing"
            );
        }
    }

    private static Map<String, Object> mapOf(Object... pairs) {
        var map = new LinkedHashMap<String, Object>();
        for (int index = 0; index < pairs.length; index += 2) {
            map.put(String.valueOf(pairs[index]), pairs[index + 1]);
        }
        return map;
    }
}
