package dev.lanshi.aiops.infrastructure.execution.registry;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Built-in action definitions mirrored from the Python action registry.
 */
public final class DefaultActionRegistry {

    private static final Map<String, Object> SERVICE_SCHEMA = closedObject(
        Map.of(
            "service",
            Map.of(
                "type",
                "string",
                "minLength",
                1,
                "maxLength",
                128,
                "pattern",
                "^[A-Za-z0-9][A-Za-z0-9_.@:-]{0,127}$"
            )
        ),
        List.of("service")
    );
    private static final Map<String, Object> CONTAINER_SCHEMA = closedObject(
        Map.of(
            "container",
            Map.of(
                "type",
                "string",
                "minLength",
                1,
                "maxLength",
                128,
                "pattern",
                "^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$"
            )
        ),
        List.of("container")
    );
    private static final Map<String, Object> DOCKER_LOGS_SCHEMA = closedObject(
        Map.of(
            "container",
            Map.of(
                "type",
                "string",
                "minLength",
                1,
                "maxLength",
                128,
                "pattern",
                "^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$"
            ),
            "tail",
            Map.of("type", "integer", "minimum", 1, "maximum", 1000)
        ),
        List.of("container")
    );
    private static final Map<String, Object> K8S_DEPLOYMENT_SCHEMA = closedObject(
        Map.of(
            "namespace",
            Map.of(
                "type",
                "string",
                "minLength",
                1,
                "maxLength",
                63,
                "pattern",
                "^[a-z0-9]([-a-z0-9.]{0,61}[a-z0-9])?$"
            ),
            "deployment",
            Map.of(
                "type",
                "string",
                "minLength",
                1,
                "maxLength",
                253,
                "pattern",
                "^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$"
            )
        ),
        List.of("namespace", "deployment")
    );
    private static final Map<String, Object> K8S_POD_LOGS_SCHEMA = closedObject(
        Map.of(
            "namespace",
            Map.of(
                "type",
                "string",
                "minLength",
                1,
                "maxLength",
                63,
                "pattern",
                "^[a-z0-9]([-a-z0-9.]{0,61}[a-z0-9])?$"
            ),
            "pod",
            Map.of(
                "type",
                "string",
                "minLength",
                1,
                "maxLength",
                253,
                "pattern",
                "^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$"
            ),
            "tail",
            Map.of("type", "integer", "minimum", 1, "maximum", 1000)
        ),
        List.of("namespace", "pod")
    );
    private static final Map<String, Object> NOTIFY_SCHEMA = closedObject(
        Map.of(
            "level",
            Map.of(
                "type",
                "string",
                "enum",
                List.of("info", "success", "warning", "error")
            ),
            "title",
            Map.of("type", "string", "minLength", 1, "maxLength", 200),
            "content",
            Map.of("type", "string", "minLength", 1, "maxLength", 5000)
        ),
        List.of("level", "title", "content")
    );
    private static final Map<String, Object> DEPLOY_SCHEMA = closedObject(
        Map.of("init", Map.of("type", "boolean")),
        List.of()
    );
    private static final Map<String, Object> CERTBOT_SCHEMA = closedObject(
        Map.of("staging", Map.of("type", "boolean")),
        List.of()
    );
    private static final Map<String, Object> FIREWALL_SCHEMA = closedObject(
        Map.of(),
        List.of()
    );
    private static final Map<String, Object> MIHOMO_SCHEMA = closedObject(
        Map.of(
            "mihomo_version",
            Map.of(
                "type",
                "string",
                "pattern",
                "^v?[0-9]+\\.[0-9]+\\.[0-9]+([-.][A-Za-z0-9]+)?$"
            ),
            "ui_version",
            Map.of(
                "type",
                "string",
                "pattern",
                "^v?[0-9]+\\.[0-9]+\\.[0-9]+([-.][A-Za-z0-9]+)?$"
            ),
            "check_only",
            Map.of("type", "boolean")
        ),
        List.of()
    );

    private DefaultActionRegistry() {}

    public static ActionRegistry build() {
        var registry = new ActionRegistry();
        register(
            registry,
            new ActionDefinition(
                "service.restart",
                "Restart an allowlisted Linux systemd service (deterministic remediation action).",
                SERVICE_SCHEMA,
                "medium",
                true,
                false,
                false,
                true,
                30.0,
                true,
                "linux",
                null,
                null,
                null,
                null,
                null,
                Set.of()
            )
        );
        register(
            registry,
            new ActionDefinition(
                "service.status",
                "Read the active state of an allowlisted Linux service.",
                SERVICE_SCHEMA,
                "low",
                false,
                true,
                true,
                false,
                15.0,
                false,
                "linux",
                null,
                null,
                null,
                null,
                null,
                Set.of()
            )
        );
        register(
            registry,
            new ActionDefinition(
                "docker.restart",
                "Restart an allowlisted Docker container through the Docker runner.",
                CONTAINER_SCHEMA,
                "medium",
                true,
                false,
                false,
                true,
                30.0,
                false,
                "docker",
                null,
                null,
                null,
                null,
                null,
                Set.of()
            )
        );
        register(
            registry,
            new ActionDefinition(
                "docker.status",
                "Read the status of an allowlisted Docker container.",
                CONTAINER_SCHEMA,
                "low",
                false,
                true,
                true,
                false,
                15.0,
                false,
                "docker",
                null,
                null,
                null,
                null,
                null,
                Set.of()
            )
        );
        register(
            registry,
            new ActionDefinition(
                "docker.logs",
                "Read bounded logs from an allowlisted Docker container.",
                DOCKER_LOGS_SCHEMA,
                "low",
                false,
                true,
                true,
                false,
                15.0,
                false,
                "docker",
                null,
                null,
                null,
                null,
                null,
                Set.of()
            )
        );
        register(
            registry,
            new ActionDefinition(
                "k8s.deployment.restart",
                "Trigger a rolling restart of an allowlisted Kubernetes Deployment.",
                K8S_DEPLOYMENT_SCHEMA,
                "medium",
                true,
                false,
                false,
                true,
                30.0,
                false,
                "kubernetes",
                null,
                null,
                null,
                null,
                null,
                Set.of()
            )
        );
        register(
            registry,
            new ActionDefinition(
                "k8s.deployment.status",
                "Read replica readiness for an allowlisted Kubernetes Deployment.",
                K8S_DEPLOYMENT_SCHEMA,
                "low",
                false,
                true,
                true,
                false,
                15.0,
                false,
                "kubernetes",
                null,
                null,
                null,
                null,
                null,
                Set.of()
            )
        );
        register(
            registry,
            new ActionDefinition(
                "k8s.pod.logs",
                "Read bounded logs from an allowlisted Kubernetes pod.",
                K8S_POD_LOGS_SCHEMA,
                "low",
                false,
                true,
                true,
                false,
                15.0,
                false,
                "kubernetes",
                null,
                null,
                null,
                null,
                null,
                Set.of()
            )
        );
        register(
            registry,
            new ActionDefinition(
                "notify.send",
                "Send a notification through the notify.sh script.",
                NOTIFY_SCHEMA,
                "low",
                false,
                true,
                false,
                true,
                15.0,
                false,
                "script",
                "scripts/notify.sh",
                null,
                null,
                null,
                null,
                Set.of("title", "content"),
                true,
                null,
                null
            )
        );
        register(
            registry,
            new ActionDefinition(
                "deploy.run",
                "Run the deploy.sh script through the controlled wrapper.",
                DEPLOY_SCHEMA,
                "high",
                true,
                false,
                false,
                true,
                300.0,
                false,
                "script",
                "scripts/deploy.sh",
                null,
                null,
                null,
                null,
                Set.of(),
                true,
                null,
                null
            )
        );
        register(
            registry,
            new ActionDefinition(
                "certbot.init",
                "Run the init-certbot.sh script.",
                CERTBOT_SCHEMA,
                "high",
                true,
                false,
                false,
                true,
                300.0,
                false,
                "script",
                "scripts/init-certbot.sh",
                null,
                null,
                null,
                null,
                Set.of(),
                true,
                null,
                null
            )
        );
        register(
            registry,
            new ActionDefinition(
                "firewall.cloudflare_sync",
                "Run the ufw-cloudflare.sh script.",
                FIREWALL_SCHEMA,
                "high",
                true,
                false,
                false,
                true,
                120.0,
                false,
                "script",
                "scripts/ufw-cloudflare.sh",
                null,
                null,
                null,
                null,
                Set.of(),
                true,
                null,
                null
            )
        );
        register(
            registry,
            new ActionDefinition(
                "mihomo.upgrade",
                "Run the upgrade-mihomo.sh script.",
                MIHOMO_SCHEMA,
                "high",
                true,
                false,
                false,
                true,
                180.0,
                false,
                "script",
                "scripts/upgrade-mihomo.sh",
                null,
                null,
                null,
                null,
                Set.of(),
                true,
                null,
                null
            )
        );
        return registry;
    }

    private static void register(
        ActionRegistry registry,
        ActionDefinition definition
    ) {
        registry.register(definition);
    }

    private static Map<String, Object> closedObject(
        Map<String, Object> properties,
        List<String> required
    ) {
        var schema = new LinkedHashMap<String, Object>();
        schema.put("type", "object");
        schema.put("properties", properties);
        schema.put("required", required);
        schema.put("additionalProperties", false);
        return schema;
    }
}
