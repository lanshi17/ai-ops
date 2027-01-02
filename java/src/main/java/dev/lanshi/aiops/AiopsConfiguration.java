package dev.lanshi.aiops;

import dev.lanshi.aiops.infrastructure.config.Settings;
import dev.lanshi.aiops.infrastructure.persistence.Database;
import dev.lanshi.aiops.application.identity.UserService;
import dev.lanshi.aiops.infrastructure.security.PasswordHasher;
import org.springframework.boot.jackson.autoconfigure.JsonMapperBuilderCustomizer;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.cfg.DateTimeFeature;

/**
 * Application wiring for configuration and persistence.
 */
@Configuration
public class AiopsConfiguration {

    @Bean
    public Settings settings() {
        return Settings.fromEnvironment();
    }

    @Bean
    public JsonMapperBuilderCustomizer aiopsJacksonCustomizer() {
        return builder ->
            builder
                .enable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)
                .disable(DateTimeFeature.WRITE_DATES_AS_TIMESTAMPS);
    }

    @Bean(destroyMethod = "close")
    public Database database(Settings settings) {
        var database = Database.open(settings);
        try {
            if (!"1".equals(System.getenv("AIOPS_SKIP_CREATE_ALL"))) {
                database.initializeSchema(settings);
            }
            return database;
        } catch (RuntimeException exception) {
            database.close();
            throw exception;
        }
    }

    @Bean
    public AdminBootstrap adminBootstrap(
        Settings settings,
        UserService userService
    ) {
        return new AdminBootstrap(settings, userService);
    }

    public static final class AdminBootstrap {

        public AdminBootstrap(Settings settings, UserService userService) {
            var username = settings.adminUsername();
            var passwordHash = settings.adminPasswordHash();
            if (
                (username != null && !username.isEmpty())
                    != (passwordHash != null && !passwordHash.isEmpty())
            ) {
                throw new IllegalStateException(
                    "AIOPS_ADMIN_USERNAME and AIOPS_ADMIN_PASSWORD_HASH must be set together"
                );
            }
            if (username == null || username.isEmpty()) {
                return;
            }
            try {
                PasswordHasher.validatePasswordHash(passwordHash);
            } catch (IllegalArgumentException exception) {
                throw new IllegalStateException(
                    "AIOPS_ADMIN_PASSWORD_HASH must be a valid scrypt password hash",
                    exception
                );
            }
            userService.ensureAdminAccount(
                username,
                passwordHash,
                settings.adminDisplayName()
            );
        }
    }
}
