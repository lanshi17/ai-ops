package dev.lanshi.aiops.infrastructure.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Arrays;
import org.junit.jupiter.api.Test;

class ApprovalParamsHashTest {

    @Test
    void canonicalJsonSortsKeysAndKeepsUnicode() {
        var nested = new LinkedHashMap<String, Object>();
        nested.put("z", "中文");
        nested.put("a", Arrays.asList(true, null));
        var value = new LinkedHashMap<String, Object>();
        value.put("nested", nested);
        assertThat(ApprovalParamsHash.canonicalJson(value))
            .isEqualTo("{\"nested\":{\"a\":[true,null],\"z\":\"中文\"}}");
    }

    @Test
    void paramsHashMatchesPythonBaselineVectors() {
        assertThat(ApprovalParamsHash.paramsHash(Map.of()))
            .isEqualTo("sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a");
        assertThat(ApprovalParamsHash.paramsHash(Map.of("service", "payments")))
            .isEqualTo("sha256:ea7cb2c8249e1a92a8a7650e60d6f0289b5d077a28e0f905f9f6f1e13c6c7b45");
        var value = new LinkedHashMap<String, Object>();
        value.put("b", 2);
        value.put("a", 1);
        assertThat(ApprovalParamsHash.canonicalJson(value)).isEqualTo("{\"a\":1,\"b\":2}");
        assertThat(ApprovalParamsHash.paramsHash(value))
            .isEqualTo("sha256:43258cff783fe7036d8a43033f830adfc60ec037382473548ac742b888292777");
        assertThat(ApprovalParamsHash.paramsHash(null))
            .isEqualTo("sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a");
    }

    @Test
    void normalizeAcceptsOptionalPrefixAndLowercases() {
        var hex = "a".repeat(64);
        assertThat(ApprovalParamsHash.normalize(" SHA256:" + hex.toUpperCase() + " "))
            .isEqualTo("sha256:" + hex);
        assertThat(ApprovalParamsHash.normalize(hex)).isEqualTo("sha256:" + hex);
        assertThatThrownBy(() -> ApprovalParamsHash.normalize("not-a-digest"))
            .isInstanceOf(IllegalArgumentException.class)
            .hasMessage("approved_params_hash must be sha256:<64 hex characters>");
    }
}
