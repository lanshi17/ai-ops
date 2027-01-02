package dev.lanshi.aiops.interfaces.http;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;

import dev.lanshi.aiops.infrastructure.config.Settings;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

class DashboardControllerWebTest {

    @TempDir
    Path tempDir;

    private Path write(String relative, String content) throws Exception {
        var path = tempDir.resolve("dashboard").resolve(relative);
        Files.createDirectories(path.getParent());
        Files.writeString(path, content, StandardCharsets.UTF_8);
        return path;
    }

    private MockMvc mockMvc(Path directory) throws Exception {
        var settings = Settings.fromEnv(
            Map.of("AIOPS_REPOSITORY_ROOT", tempDir.toString())
        );
        return MockMvcBuilders.standaloneSetup(
            new DashboardController(settings, directory)
        ).build();
    }

    @Test
    void servesDashboardIndexAssetsAndSpaRoutes() throws Exception {
        write(
            "index.html",
            "<html><script src=\"/dashboard/app.js\"></script></html>"
        );
        write("app.js", "console.log('dashboard-app');");
        write("styles.css", "body { color: black; }");
        write("overview/index.html", "overview-page");
        write("incidents/index.html", "incidents-page");
        write("incidents/list/index.html", "incidents-list-page");
        write("machines/index.html", "machines-page");
        write("machines/list/index.html", "machines-list-page");
        write("incident.html", "incident-page");
        write("machine.html", "machine-page");
        write("audit/events/index.html", "audit-events-page");
        write("users/manage/index.html", "users-manage-page");
        var mvc = mockMvc(tempDir.resolve("dashboard"));

        var root = mvc.perform(get("/dashboard")).andReturn();
        assertThat(root.getResponse().getStatus()).isEqualTo(307);
        assertThat(root.getResponse().getHeader("Location"))
            .isEqualTo("/dashboard/");

        var index = mvc.perform(get("/dashboard/")).andReturn();
        assertThat(index.getResponse().getStatus()).isEqualTo(200);
        assertThat(index.getResponse().getContentType())
            .contains("text/html");
        assertThat(index.getResponse().getContentAsString())
            .contains("/dashboard/app.js");

        for (var route : new String[] {
            "/dashboard/app.js",
            "/dashboard/styles.css",
            "/dashboard/overview/",
            "/dashboard/incidents/",
            "/dashboard/incidents/list",
            "/dashboard/incidents/list/",
            "/dashboard/machines/",
            "/dashboard/machines/list",
            "/dashboard/machines/list/",
            "/dashboard/incidents/INC-2026-TEST",
            "/dashboard/machines/ui-host",
            "/dashboard/machines/ui-host/scripts",
            "/dashboard/machines/ui-host/runtime",
            "/dashboard/machines/ui-host/secrets",
            "/dashboard/machines/ui-host/notes",
            "/dashboard/machines/ui-host/history",
            "/dashboard/machines/ui-host/actions",
            "/dashboard/machines/ui-host/resources",
            "/dashboard/audit/events/",
            "/dashboard/users/manage/"
        }) {
            var result = mvc.perform(get(route)).andReturn();
            assertThat(result.getResponse().getStatus())
                .withFailMessage("route %s status", route)
                .isEqualTo(200);
            assertThat(result.getResponse().getContentLength())
                .withFailMessage("route %s body", route)
                .isGreaterThan(0);
        }
        assertThat(
            mvc.perform(get("/dashboard/app.js"))
                .andReturn()
                .getResponse()
                .getContentAsString()
        ).contains("dashboard-app");
        assertThat(
            mvc.perform(get("/dashboard/incidents/list"))
                .andReturn()
                .getResponse()
                .getContentAsString()
        ).isEqualTo("incidents-list-page");
        assertThat(
            mvc.perform(get("/dashboard/machines/ui-host/unknown"))
                .andReturn()
                .getResponse()
                .getStatus()
        ).isEqualTo(404);
        assertThat(
            mvc.perform(get("/dashboard/missing.js"))
                .andReturn()
                .getResponse()
                .getStatus()
        ).isEqualTo(404);
    }

    @Test
    void blocksPathTraversalAndReportsMissingAssets() throws Exception {
        Files.writeString(
            tempDir.resolve("secret.txt"),
            "must-not-leak"
        );
        write("index.html", "<html>dashboard-index</html>");
        var mvc = mockMvc(tempDir.resolve("dashboard"));
        MvcResult traversal;
        try {
            traversal = mvc.perform(
                get("/dashboard/%2e%2e/secret.txt")
            ).andReturn();
        } catch (Exception exception) {
            traversal = null;
        }
        if (traversal != null) {
            assertThat(traversal.getResponse().getStatus())
                .isEqualTo(404);
            assertThat(
                traversal.getResponse()
                    .getContentAsString(StandardCharsets.UTF_8)
            ).doesNotContain("must-not-leak");
        }
        var missing = mockMvc(tempDir.resolve("missing-dashboard"));
        var response = missing.perform(get("/dashboard")).andReturn()
            .getResponse();
        assertThat(response.getStatus()).isEqualTo(503);
        assertThat(response.getContentAsString())
            .contains("Dashboard assets are not installed");
    }
}
