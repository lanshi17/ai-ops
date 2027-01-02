package dev.lanshi.aiops;

import dev.lanshi.aiops.infrastructure.config.Settings;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.NONE)
class AiopsPlatformApplicationTest {

    @TestConfiguration
    static class TestSettings {

        @Bean(name = "testSettings")
        @Primary
        Settings settings() {
            return Settings.fromEnv(Map.of("AIOPS_DATABASE_URL", "sqlite://"));
        }
    }

    @Test
    void contextLoads() {}
}
