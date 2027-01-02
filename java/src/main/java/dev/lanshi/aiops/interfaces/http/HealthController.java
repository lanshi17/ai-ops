package dev.lanshi.aiops.interfaces.http;

import dev.lanshi.aiops.infrastructure.persistence.Database;
import java.util.LinkedHashMap;
import java.util.Map;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Health endpoint matching the Python Incident API contract.
 */
@RestController
public final class HealthController {

    private static final String SERVICE = "aiops-incident-api";
    private static final String VERSION = "0.1.0";

    private final Database database;

    public HealthController(Database database) {
        this.database = database;
    }

    @GetMapping("/health")
    public ResponseEntity<Map<String, Object>> health() {
        boolean healthy = database.healthy();
        var body = new LinkedHashMap<String, Object>();
        body.put("status", healthy ? "ok" : "degraded");
        body.put("service", SERVICE);
        body.put("version", VERSION);
        body.put("database", healthy ? "ok" : "error");
        return ResponseEntity.status(healthy ? HttpStatus.OK : HttpStatus.SERVICE_UNAVAILABLE)
            .contentType(MediaType.APPLICATION_JSON)
            .body(body);
    }
}
