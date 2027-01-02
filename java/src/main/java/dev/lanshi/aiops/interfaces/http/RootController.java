package dev.lanshi.aiops.interfaces.http;

import java.net.URI;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Root redirect to the dashboard, matching the Python API behaviour.
 */
@RestController
public final class RootController {

    @GetMapping("/")
    public ResponseEntity<Void> root() {
        return ResponseEntity.status(HttpStatus.TEMPORARY_REDIRECT)
            .location(URI.create("/dashboard/"))
            .build();
    }
}
