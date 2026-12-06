package com.xunim.authservice.dto.request;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;

public record LoginRequest(
        @Schema(description = "Username or email address", example = "edson.oliveira")
        @NotBlank(message = "Username or email is required")
        String login,

        @Schema(example = "Str0ng!Pass2026")
        @NotBlank(message = "Password is required")
        String password
) {
}
