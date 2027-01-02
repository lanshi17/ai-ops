package dev.lanshi.aiops.infrastructure.execution.manifest;

/**
 * One fixed or parameter-derived token in a manifest script's downward-closed
 * argv template. No token is ever evaluated by a shell.
 */
public sealed interface ManifestArgvItem
    permits ManifestArgvItem.Literal, ManifestArgvItem.Argument {

    record Literal(String value) implements ManifestArgvItem {}

    /**
     * A conditional flag/value argument derived from a named request parameter.
     *
     * @param param request parameter name; omitted for condition-only flags
     * @param flag literal flag emitted before the value or when the condition
     *             is truthy
     * @param condition request parameter whose truthiness gates the flag
     */
    record Argument(
        String param,
        String flag,
        String condition
    ) implements ManifestArgvItem {}
}
