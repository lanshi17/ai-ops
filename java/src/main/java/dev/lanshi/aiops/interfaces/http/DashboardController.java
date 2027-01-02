package dev.lanshi.aiops.interfaces.http;

import dev.lanshi.aiops.infrastructure.config.Settings;
import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import java.util.Set;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RestController;

/**
 * Serves the static Incident Dashboard assets with SPA route fallbacks.
 */
@RestController
public final class DashboardController {

    private static final Set<String> MACHINE_SECTIONS = Set.of(
        "scripts",
        "runtime",
        "secrets",
        "notes",
        "history",
        "actions",
        "resources"
    );
    private static final Map<String, MediaType> MEDIA_TYPES = Map.ofEntries(
        Map.entry("html", new MediaType("text", "html", StandardCharsets.UTF_8)),
        Map.entry("js", new MediaType("text", "javascript", StandardCharsets.UTF_8)),
        Map.entry("mjs", new MediaType("text", "javascript", StandardCharsets.UTF_8)),
        Map.entry("css", new MediaType("text", "css", StandardCharsets.UTF_8)),
        Map.entry("json", new MediaType("application", "json", StandardCharsets.UTF_8)),
        Map.entry("svg", MediaType.valueOf("image/svg+xml")),
        Map.entry("png", MediaType.IMAGE_PNG),
        Map.entry("jpg", MediaType.IMAGE_JPEG),
        Map.entry("jpeg", MediaType.IMAGE_JPEG),
        Map.entry("ico", MediaType.valueOf("image/x-icon"))
    );

    private final Settings settings;
    private final Path explicitDirectory;

    @Autowired
    public DashboardController(Settings settings) {
        this(settings, null);
    }

    public DashboardController(
        Settings settings,
        Path explicitDirectory
    ) {
        this.settings = settings;
        this.explicitDirectory = explicitDirectory;
    }

    @GetMapping("/dashboard")
    public ResponseEntity<byte[]> dashboardRoot() {
        if (dashboardDirectory() == null) {
            return dashboardMissing();
        }
        return redirect("/dashboard/");
    }

    @GetMapping("/dashboard/")
    public ResponseEntity<byte[]> dashboardIndex() {
        return serve("index.html");
    }

    @GetMapping({
        "/dashboard/incidents/list",
        "/dashboard/incidents/list/"
    })
    public ResponseEntity<byte[]> incidentsList() {
        return serve("incidents/list/index.html");
    }

    @GetMapping({
        "/dashboard/machines/list",
        "/dashboard/machines/list/"
    })
    public ResponseEntity<byte[]> machinesList() {
        return serve("machines/list/index.html");
    }

    @GetMapping("/dashboard/incidents/{incidentId}")
    public ResponseEntity<byte[]> incidentPage(
        @PathVariable String incidentId
    ) {
        return serve("incident.html");
    }

    @GetMapping("/dashboard/machines/{machineId}")
    public ResponseEntity<byte[]> machinePage(
        @PathVariable String machineId
    ) {
        return serve("machine.html");
    }

    @GetMapping("/dashboard/machines/{machineId}/{section}")
    public ResponseEntity<byte[]> machineSectionPage(
        @PathVariable String machineId,
        @PathVariable String section
    ) {
        if (!MACHINE_SECTIONS.contains(section)) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND)
                .contentType(MediaType.TEXT_PLAIN)
                .body(new byte[0]);
        }
        return serve("machine.html");
    }

    @GetMapping("/dashboard/**")
    public ResponseEntity<byte[]> dashboardAsset(
        jakarta.servlet.http.HttpServletRequest request
    ) {
        var uri = request.getRequestURI();
        var prefix = request.getContextPath() + "/dashboard/";
        if (!uri.startsWith(prefix)) {
            return notFound();
        }
        var relative = uri.substring(prefix.length());
        if (relative.isEmpty() || relative.endsWith("/")) {
            relative += "index.html";
        }
        return serve(relative);
    }

    private ResponseEntity<byte[]> serve(String relative) {
        var root = dashboardDirectory();
        if (root == null) {
            return dashboardMissing();
        }
        try {
            var realRoot = root.toRealPath();
            var candidate = realRoot
                .resolve(relative)
                .normalize();
            if (!candidate.startsWith(realRoot)) {
                return notFound();
            }
            if (Files.isDirectory(candidate)) {
                candidate = candidate.resolve("index.html");
            }
            if (!Files.isRegularFile(candidate)) {
                return notFound();
            }
            var realCandidate = candidate.toRealPath();
            if (!realCandidate.startsWith(realRoot)) {
                return notFound();
            }
            return ResponseEntity.ok()
                .contentType(contentType(candidate.getFileName().toString()))
                .body(Files.readAllBytes(realCandidate));
        } catch (IOException exception) {
            return notFound();
        }
    }

    private Path dashboardDirectory() {
        if (explicitDirectory != null) {
            return Files.isDirectory(explicitDirectory)
                ? explicitDirectory.toAbsolutePath().normalize()
                : null;
        }
        var repositoryRoot = settings.repositoryRoot();
        if (repositoryRoot != null && !repositoryRoot.isBlank()) {
            var candidate = Path.of(repositoryRoot).resolve("dashboard");
            if (Files.isDirectory(candidate)) {
                return candidate.toAbsolutePath().normalize();
            }
        }
        var cwd = Path.of("").toAbsolutePath();
        for (var base : new Path[] {cwd, cwd.getParent()}) {
            if (base == null) {
                continue;
            }
            var candidate = base.resolve("dashboard");
            if (Files.isDirectory(candidate)) {
                return candidate.normalize();
            }
        }
        return null;
    }

    private static MediaType contentType(String name) {
        var dot = name.lastIndexOf('.');
        var extension = dot >= 0
            ? name.substring(dot + 1).toLowerCase()
            : "";
        return MEDIA_TYPES.getOrDefault(
            extension,
            MediaType.APPLICATION_OCTET_STREAM
        );
    }

    private static ResponseEntity<byte[]> redirect(String location) {
        return ResponseEntity.status(HttpStatus.TEMPORARY_REDIRECT)
            .location(URI.create(location))
            .body(new byte[0]);
    }

    private static ResponseEntity<byte[]> dashboardMissing() {
        return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE)
            .contentType(new MediaType("text", "html", StandardCharsets.UTF_8))
            .body(
                ("<h1>Incident Dashboard</h1>"
                    + "<p>Dashboard assets are not installed.</p>")
                    .getBytes(StandardCharsets.UTF_8)
            );
    }

    private static ResponseEntity<byte[]> notFound() {
        return ResponseEntity.status(HttpStatus.NOT_FOUND)
            .contentType(MediaType.TEXT_PLAIN)
            .body(new byte[0]);
    }
}
