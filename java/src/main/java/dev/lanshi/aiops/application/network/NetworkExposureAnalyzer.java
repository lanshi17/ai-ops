package dev.lanshi.aiops.application.network;

import dev.lanshi.aiops.domain.network.IpAddresses;
import dev.lanshi.aiops.domain.time.Timestamps;
import dev.lanshi.aiops.infrastructure.security.ApprovalParamsHash;
import dev.lanshi.aiops.infrastructure.security.Redactor;
import java.math.BigDecimal;
import java.math.RoundingMode;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Nondestructive network exposure catalog extraction and finding analysis.
 */
public final class NetworkExposureAnalyzer {

    public static final List<String> NETWORK_CATALOG_SECTIONS = List.of(
        "listening_ports",
        "services",
        "certificates",
        "firewall_rules"
    );
    private static final Map<Integer, List<String>> HIGH_RISK_PORTS = Map.ofEntries(
        Map.entry(21, List.of("medium", "ftp")),
        Map.entry(22, List.of("medium", "ssh")),
        Map.entry(23, List.of("critical", "telnet")),
        Map.entry(135, List.of("high", "msrpc")),
        Map.entry(139, List.of("high", "netbios")),
        Map.entry(161, List.of("medium", "snmp")),
        Map.entry(445, List.of("critical", "smb")),
        Map.entry(512, List.of("high", "rexec")),
        Map.entry(513, List.of("high", "rlogin")),
        Map.entry(514, List.of("high", "rsh")),
        Map.entry(1433, List.of("high", "mssql")),
        Map.entry(1521, List.of("high", "oracle")),
        Map.entry(2049, List.of("high", "nfs")),
        Map.entry(2375, List.of("critical", "docker")),
        Map.entry(2376, List.of("high", "docker-tls")),
        Map.entry(3306, List.of("high", "mysql")),
        Map.entry(3389, List.of("high", "rdp")),
        Map.entry(5432, List.of("high", "postgres")),
        Map.entry(5900, List.of("high", "vnc")),
        Map.entry(5985, List.of("high", "winrm")),
        Map.entry(5986, List.of("high", "winrm-tls")),
        Map.entry(6379, List.of("critical", "redis")),
        Map.entry(9200, List.of("high", "elasticsearch")),
        Map.entry(9300, List.of("high", "elasticsearch")),
        Map.entry(11211, List.of("high", "memcached")),
        Map.entry(27017, List.of("critical", "mongodb"))
    );
    private static final Set<String> PUBLIC_BIND_ADDRESSES = Set.of(
        "0.0.0.0",
        "::",
        "[::]",
        "*",
        "any",
        "all",
        "anywhere"
    );
    private static final Set<String> ANY_SOURCE_VALUES = Set.of(
        "0.0.0.0/0",
        "::/0",
        "0.0.0.0",
        "::",
        "[::]/0",
        "0.0.0.0/0.0.0.0",
        "any",
        "all",
        "*",
        "anywhere"
    );
    private static final Set<String> ALLOW_ACTIONS = Set.of(
        "allow",
        "accept",
        "permit",
        "pass"
    );
    private static final Map<String, Integer> SEVERITY_RANK = Map.of(
        "critical",
        5,
        "high",
        4,
        "medium",
        3,
        "warning",
        3,
        "low",
        2,
        "info",
        1
    );

    private NetworkExposureAnalyzer() {}

    public static Map<String, List<Object>> extractNetworkCatalog(
        Map<String, Object> report
    ) {
        var source = report == null ? Map.<String, Object>of() : report;
        var result = new LinkedHashMap<String, List<Object>>();
        result.put(
            "listening_ports",
            listField(source, "listening_ports", "ports")
        );
        result.put("services", listField(source, "services", "service_catalog"));
        result.put(
            "certificates",
            listField(source, "certificates", "tls_certificates")
        );
        result.put(
            "firewall_rules",
            listField(source, "firewall_rules", "network_firewall_rules")
        );
        return result;
    }

    private static List<Object> listField(Map<String, Object> source, String... names) {
        for (var name : names) {
            if (source.get(name) instanceof List<?> list) {
                var result = new ArrayList<Object>();
                for (var item : list.subList(0, Math.min(256, list.size()))) {
                    result.add(Redactor.redactData(item, 512, 8, 64));
                }
                return result;
            }
        }
        return List.of();
    }

    public static List<Map<String, Object>> collectMachineFindings(
        String machineId,
        Map<String, Object> report,
        Instant receivedAt,
        Instant now
    ) {
        var current = now == null ? Timestamps.utcNow() : now;
        var catalog = extractNetworkCatalog(report);
        var findings = new LinkedHashMap<String, Map<String, Object>>();
        for (var item : catalog.get("listening_ports")) {
            var parsed = parsePortEntry(item);
            if (parsed == null) {
                continue;
            }
            int port = (Integer) parsed.get("port");
            var risk = HIGH_RISK_PORTS.get(port);
            if (risk == null) {
                continue;
            }
            var address = (String) parsed.get("address");
            if (isLoopbackAddress(address)) {
                continue;
            }
            var baseSeverity = risk.get(0);
            var serviceName = risk.get(1);
            boolean isPublic = isPublicBind(address);
            var severity = isPublic ? baseSeverity : downgradeSeverity(baseSeverity);
            var protocol = (String) parsed.get("protocol");
            var process = (String) parsed.get("process");
            var key = port + "/" + protocol + "/"
                + (process == null ? "unknown" : process);
            var finding = makeFinding(
                machineId,
                severity,
                "exposed_high_risk_port",
                key,
                "High-risk service " + serviceName + " exposed on port " + port,
                "Machine " + machineId + " listens on port " + port + " ("
                    + serviceName + ", " + protocol + ") at "
                    + (address == null ? "unknown/any address" : address) + ".",
                "Restrict the listener to loopback or a trusted management network, "
                    + "or block the port at the firewall after owner approval.",
                mapOf(
                    "port", port,
                    "protocol", protocol,
                    "address", address,
                    "process", process,
                    "public_bind", isPublic,
                    "risk_service", serviceName
                ),
                receivedAt
            );
            addFinding(findings, finding);
        }
        for (var item : catalog.get("certificates")) {
            var data = asMap(item);
            var expiresRaw = firstPresent(
                data,
                "expires_at",
                "not_after",
                "notAfter",
                "expiry",
                "expires",
                "exp",
                "valid_until"
            );
            var expiresAt = parseDatetimeValue(expiresRaw);
            if (expiresAt == null) {
                continue;
            }
            var name = truncate(
                String.valueOf(
                    firstPresent(
                        data,
                        "name",
                        "subject",
                        "common_name",
                        "host",
                        "domain",
                        "path",
                        "file"
                    ) == null
                        ? "unnamed-certificate"
                        : firstPresent(
                            data,
                            "name",
                            "subject",
                            "common_name",
                            "host",
                            "domain",
                            "path",
                            "file"
                        )
                ),
                256
            );
            double daysLeft = round1(
                (expiresAt.getEpochSecond() - current.getEpochSecond()) / 86400.0
            );
            String severity;
            String kind;
            String title;
            String recommendation;
            if (daysLeft <= 0) {
                severity = "critical";
                kind = "certificate_expired";
                title = "Certificate expired: " + name;
                recommendation = "Renew and redeploy the certificate immediately.";
            } else if (daysLeft <= 30) {
                severity = "high";
                kind = "certificate_expiring";
                title = "Certificate expires within 30 days: " + name;
                recommendation = "Renew and deploy the certificate before expiry.";
            } else {
                continue;
            }
            addFinding(
                findings,
                makeFinding(
                    machineId,
                    severity,
                    kind,
                    name,
                    title,
                    "Certificate " + name + " on " + machineId
                        + " expires at " + Timestamps.isoformatZ(expiresAt)
                        + " (" + daysLeft + " days).",
                    recommendation,
                    mapOf(
                        "name", name,
                        "expires_at", Timestamps.isoformatZ(expiresAt),
                        "days_left", daysLeft
                    ),
                    receivedAt
                )
            );
        }
        var firewallRules = catalog.get("firewall_rules");
        for (int index = 0; index < firewallRules.size(); index++) {
            var data = asMap(firewallRules.get(index));
            var action = String.valueOf(
                firstPresent(data, "action", "decision", "verdict", "policy") == null
                    ? ""
                    : firstPresent(data, "action", "decision", "verdict", "policy")
            ).strip().toLowerCase();
            if (!ALLOW_ACTIONS.contains(action)) {
                continue;
            }
            var direction = String.valueOf(
                firstPresent(data, "direction", "chain", "flow") == null
                    ? ""
                    : firstPresent(data, "direction", "chain", "flow")
            ).strip().toLowerCase();
            if (Set.of("egress", "outbound", "output").contains(direction)) {
                continue;
            }
            var source = String.valueOf(
                firstPresent(
                    data,
                    "source",
                    "source_address",
                    "src",
                    "cidr",
                    "from",
                    "source_cidr",
                    "remote"
                ) == null
                    ? ""
                    : firstPresent(
                        data,
                        "source",
                        "source_address",
                        "src",
                        "cidr",
                        "from",
                        "source_cidr",
                        "remote"
                    )
            ).strip().toLowerCase();
            if (!ANY_SOURCE_VALUES.contains(source)) {
                continue;
            }
            var portValue = firstPresent(
                data,
                "port",
                "dst_port",
                "dport",
                "destination_port",
                "port_range",
                "ports",
                "to_port"
            );
            var rawRuleName = firstPresent(data, "name", "rule", "id", "description");
            var ruleName = truncate(
                rawRuleName == null ? "rule-" + index : String.valueOf(rawRuleName),
                256
            );
            var portText = portValue == null
                ? ""
                : String.valueOf(portValue).strip().toLowerCase();
            var portRange = parsePortRange(portValue);
            if (
                portText.isEmpty()
                    || Set.of("any", "all", "*").contains(portText)
                    || (portRange != null
                        && portRange[0] == 0
                        && portRange[1] == 65535)
            ) {
                addFinding(
                    findings,
                    makeFinding(
                        machineId,
                        "critical",
                        "firewall_allow_all",
                        ruleName,
                        "Firewall allows any source to all ports: " + ruleName,
                        "Firewall rule " + ruleName + " on " + machineId
                            + " permits traffic from any source to all ports.",
                        "Restrict the rule to required source networks and ports, "
                            + "then reload the firewall after owner approval.",
                        mapOf(
                            "rule", ruleName,
                            "action", action,
                            "source", source,
                            "port", portText.isEmpty() ? "any" : portText,
                            "protocol", firstPresent(data, "protocol", "proto")
                        ),
                        receivedAt
                    )
                );
                continue;
            }
            if (portRange == null) {
                continue;
            }
            var matched = new ArrayList<Integer>();
            var severity = "medium";
            for (var entry : HIGH_RISK_PORTS.entrySet()) {
                int port = entry.getKey();
                if (port >= portRange[0] && port <= portRange[1]) {
                    matched.add(port);
                    if (severityRank(entry.getValue().get(0)) > severityRank(severity)) {
                        severity = entry.getValue().get(0);
                    }
                }
            }
            if (matched.isEmpty()) {
                continue;
            }
            matched.sort(Integer::compareTo);
            addFinding(
                findings,
                makeFinding(
                    machineId,
                    severity,
                    "firewall_allows_high_risk_port",
                    ruleName,
                    "Firewall allows any source to high-risk port: " + ruleName,
                    "Firewall rule " + ruleName + " on " + machineId
                        + " permits any source to port range " + portRange[0]
                        + "-" + portRange[1] + " (matches " + matched + ").",
                    "Limit the source range for the high-risk service or disable "
                        + "public access after owner approval.",
                    mapOf(
                        "rule", ruleName,
                        "action", action,
                        "source", source,
                        "port", portText,
                        "matched_high_risk_ports", matched,
                        "protocol", firstPresent(data, "protocol", "proto")
                    ),
                    receivedAt
                )
            );
        }
        var sorted = new ArrayList<>(findings.values());
        sorted.sort(
            Comparator.comparingInt(
                (Map<String, Object> item) ->
                    -severityRank(String.valueOf(item.get("severity")))
            )
                .thenComparing(item -> String.valueOf(item.get("kind")))
                .thenComparing(item -> String.valueOf(item.get("key")))
        );
        return List.copyOf(sorted);
    }

    public static String canonicalSectionItem(String section, Object item) {
        if (!(item instanceof Map<?, ?> raw)) {
            return ApprovalParamsHash.canonicalJson(item);
        }
        var map = stringMap(raw);
        if (section.equals("listening_ports")) {
            var port = value(map, "port", "local_port", "listen_port");
            var protocol = value(map, "protocol", "proto");
            var address = value(map, "address", "bind", "host", "ip");
            if (port != null) {
                return (address == null ? "" : address) + ":" + port + "/"
                    + (protocol == null ? "" : protocol);
            }
        } else if (section.equals("services")) {
            var name = value(map, "name", "service");
            if (name != null) {
                return name;
            }
        } else if (section.equals("certificates")) {
            var name = value(map, "name", "subject", "common_name", "host", "domain", "path");
            if (name != null) {
                return name;
            }
        } else if (section.equals("firewall_rules")) {
            var name = value(map, "name", "rule", "id");
            if (name != null) {
                return name;
            }
            var action = value(map, "action", "decision", "verdict");
            var source = value(map, "source", "source_address", "src", "cidr");
            var port = value(map, "port", "dst_port", "dport", "port_range");
            return (action == null ? "" : action) + ":"
                + (source == null ? "" : source) + ":"
                + (port == null ? "" : port);
        }
        var identity = value(map, "name", "service", "id", "subject", "port");
        if (identity != null) {
            return identity;
        }
        return ApprovalParamsHash.canonicalJson(item);
    }

    public static int severityRank(String severity) {
        return SEVERITY_RANK.getOrDefault(
            severity == null ? "" : severity.toLowerCase(),
            0
        );
    }

    private static void addFinding(
        Map<String, Map<String, Object>> findings,
        Map<String, Object> finding
    ) {
        var id = String.valueOf(finding.get("finding_id"));
        var existing = findings.get(id);
        if (
            existing == null
                || severityRank(String.valueOf(finding.get("severity")))
                    > severityRank(String.valueOf(existing.get("severity")))
        ) {
            findings.put(id, finding);
        }
    }

    private static Map<String, Object> makeFinding(
        String machineId,
        String severity,
        String kind,
        String key,
        String title,
        String summary,
        String recommendation,
        Map<String, Object> evidence,
        Instant receivedAt
    ) {
        var map = new LinkedHashMap<String, Object>();
        map.put("finding_id", findingIdentity(machineId, kind, key));
        map.put("machine_id", machineId);
        map.put("severity", severity);
        map.put("kind", kind);
        map.put("key", key);
        map.put("title", title);
        map.put("summary", summary);
        map.put("recommendation", recommendation);
        map.put("evidence", Redactor.redactData(evidence, 512, 8, 64));
        map.put("source_received_at", Timestamps.isoformatZ(receivedAt));
        return map;
    }

    private static String findingIdentity(String machineId, String kind, String key) {
        var canonical = ApprovalParamsHash.canonicalJson(
            mapOf("machine_id", machineId, "kind", kind, "key", key)
        );
        try {
            var digest = MessageDigest.getInstance("SHA-256")
                .digest(canonical.getBytes(StandardCharsets.UTF_8));
            return "NSF-" + HexFormat.of().formatHex(digest)
                .substring(0, 24)
                .toUpperCase();
        } catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException("SHA-256 is not available", exception);
        }
    }

    private static Map<String, Object> parsePortEntry(Object item) {
        if (item instanceof String) {
            var textValue = ((String) item).strip();
            if (textValue.isEmpty()) {
                return null;
            }
            String address = null;
            String protocol = null;
            if (textValue.contains(":") && !textValue.startsWith("::")) {
                int index = textValue.lastIndexOf(':');
                address = textValue.substring(0, index).strip();
                if (address.startsWith("[") && address.endsWith("]")) {
                    address = address.substring(1, address.length() - 1);
                }
                textValue = textValue.substring(index + 1);
            }
            if (textValue.contains("/")) {
                int slash = textValue.indexOf('/');
                protocol = textValue.substring(slash + 1);
                textValue = textValue.substring(0, slash);
            }
            Integer port = parsePortNumber(textValue);
            if (port == null) {
                return null;
            }
            var result = new LinkedHashMap<String, Object>();
            result.put("port", port);
            result.put(
                "protocol",
                protocol == null || protocol.strip().isEmpty()
                    ? "tcp"
                    : protocol.strip().toLowerCase()
            );
            result.put("address", address == null || address.isEmpty() ? null : address);
            result.put("process", null);
            return result;
        }
        var data = asMap(item);
        var portValue = firstPresent(
            data,
            "port",
            "local_port",
            "listen_port",
            "listen",
            "number",
            "port_number"
        );
        var protocol = firstPresent(data, "protocol", "proto");
        var address = firstPresent(
            data,
            "address",
            "bind",
            "bind_address",
            "local_address",
            "host",
            "ip",
            "listen_address"
        );
        var process = firstPresent(
            data,
            "process",
            "process_name",
            "service",
            "name",
            "program",
            "command"
        );
        Integer port;
        if (portValue instanceof String text) {
            var portText = text.strip();
            if (portText.contains("/")) {
                int slash = portText.indexOf('/');
                if (protocol == null) {
                    protocol = portText.substring(slash + 1);
                }
                portText = portText.substring(0, slash);
            }
            port = parsePortNumber(portText);
        } else if (portValue instanceof Integer number) {
            port = number;
        } else if (portValue instanceof Long number) {
            port = number >= 1 && number <= 65535 ? number.intValue() : null;
        } else {
            port = null;
        }
        if (port == null || port < 1 || port > 65535) {
            return null;
        }
        var result = new LinkedHashMap<String, Object>();
        result.put("port", port);
        result.put(
            "protocol",
            protocol == null ? "tcp" : String.valueOf(protocol).strip().toLowerCase()
        );
        result.put(
            "address",
            address == null ? null : String.valueOf(address).strip()
        );
        result.put(
            "process",
            process == null ? null : String.valueOf(process).strip()
        );
        return result;
    }

    private static Integer parsePortNumber(String text) {
        if (text == null || text.isEmpty() || !text.chars().allMatch(Character::isDigit)) {
            return null;
        }
        try {
            int value = Integer.parseInt(text);
            return value >= 1 && value <= 65535 ? value : null;
        } catch (NumberFormatException exception) {
            return null;
        }
    }

    private static boolean isLoopbackAddress(String address) {
        if (address == null || address.isBlank()) {
            return false;
        }
        var text = address.strip();
        if (text.startsWith("[") && text.endsWith("]")) {
            text = text.substring(1, text.length() - 1);
        }
        text = text.toLowerCase();
        if (text.equals("localhost")) {
            return true;
        }
        try {
            var canonical = IpAddresses.normalizeAddress(text);
            return canonical.startsWith("127.") || canonical.equals("::1");
        } catch (IllegalArgumentException exception) {
            return text.startsWith("127.") || text.equals("::1");
        }
    }

    private static boolean isPublicBind(String address) {
        if (address == null || address.isBlank()) {
            return true;
        }
        return PUBLIC_BIND_ADDRESSES.contains(address.strip().toLowerCase());
    }

    private static String downgradeSeverity(String value) {
        return switch (value) {
            case "critical" -> "high";
            case "high" -> "medium";
            case "medium" -> "low";
            case "low" -> "info";
            case "info" -> "info";
            case "warning" -> "low";
            default -> value;
        };
    }

    private static int[] parsePortRange(Object value) {
        if (value == null) {
            return null;
        }
        var text = String.valueOf(value).strip().toLowerCase();
        if (text.isEmpty() || text.equals("none")) {
            return null;
        }
        if (Set.of("any", "all", "*", "anywhere").contains(text)) {
            return text.equals("anywhere") ? null : new int[] { 0, 65535 };
        }
        for (var separator : List.of("-", ":", "_")) {
            if (text.contains(separator)) {
                int index = text.indexOf(separator);
                var left = text.substring(0, index);
                var right = text.substring(index + 1);
                if (
                    left.chars().allMatch(Character::isDigit)
                        && right.chars().allMatch(Character::isDigit)
                        && !left.isEmpty()
                        && !right.isEmpty()
                ) {
                    int low = Integer.parseInt(left);
                    int high = Integer.parseInt(right);
                    if (low <= high && low >= 1 && low <= 65535 && high >= 1 && high <= 65535) {
                        return new int[] { low, high };
                    }
                }
                return null;
            }
        }
        if (text.chars().allMatch(Character::isDigit)) {
            int number = Integer.parseInt(text);
            if (number >= 1 && number <= 65535) {
                return new int[] { number, number };
            }
        }
        return null;
    }

    private static Instant parseDatetimeValue(Object value) {
        if (value == null) {
            return null;
        }
        if (value instanceof Instant instant) {
            return instant;
        }
        var text = String.valueOf(value).strip();
        if (text.isEmpty()) {
            return null;
        }
        if (text.chars().allMatch(Character::isDigit)) {
            try {
                return Instant.ofEpochSecond(Long.parseLong(text));
            } catch (NumberFormatException | java.time.DateTimeException exception) {
                return null;
            }
        }
        try {
            return Timestamps.parseDatetime(text);
        } catch (IllegalArgumentException exception) {
            return null;
        }
    }

    private static Object firstPresent(Map<String, Object> data, String... keys) {
        for (var key : keys) {
            var value = data.get(key);
            if (value != null && !String.valueOf(value).isEmpty()) {
                return value;
            }
        }
        return null;
    }

    private static String value(Map<String, Object> data, String... keys) {
        var found = firstPresent(data, keys);
        return found == null ? null : String.valueOf(found);
    }

    private static Map<String, Object> asMap(Object item) {
        if (item instanceof Map<?, ?> raw) {
            return stringMap(raw);
        }
        return Map.of();
    }

    private static Map<String, Object> stringMap(Map<?, ?> raw) {
        var map = new LinkedHashMap<String, Object>();
        raw.forEach((key, item) -> map.put(String.valueOf(key), item));
        return map;
    }

    private static double round1(double value) {
        return BigDecimal.valueOf(value)
            .setScale(1, RoundingMode.HALF_EVEN)
            .doubleValue();
    }

    private static String truncate(String value, int maxLength) {
        return value.length() <= maxLength ? value : value.substring(0, maxLength);
    }

    private static Map<String, Object> mapOf(Object... pairs) {
        var map = new LinkedHashMap<String, Object>();
        for (int index = 0; index < pairs.length; index += 2) {
            map.put(String.valueOf(pairs[index]), pairs[index + 1]);
        }
        return map;
    }
}
