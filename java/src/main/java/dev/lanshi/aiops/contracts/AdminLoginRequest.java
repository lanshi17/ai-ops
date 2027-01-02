package dev.lanshi.aiops.contracts;

import com.fasterxml.jackson.annotation.JsonProperty;

/**
 * Request model for dashboard administrator login.
 */
public record AdminLoginRequest(
    @JsonProperty("username") String username,
    @JsonProperty("password") String password
) {

    public AdminLoginRequest {
        username = ContractChecks.requiredTrimmedMin(
            username,
            "username",
            1,
            32
        ).toLowerCase();
        if (password == null) {
            throw new ValidationException("password", "Field required", "missing");
        }
        if (password.isEmpty()) {
            throw new ValidationException(
                "password",
                "String should have at least 1 character",
                "string_too_short"
            );
        }
        ContractChecks.checkMaxLength(password, "password", 1024);
        ContractChecks.rejectControlChars(password, "password");
    }
}
