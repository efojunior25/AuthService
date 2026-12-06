package com.xunim.authservice.dto.request;

import com.xunim.authservice.domain.enums.Role;
import jakarta.validation.constraints.NotEmpty;

import java.util.Set;

public record UpdateUserRolesRequest(
        @NotEmpty(message = "At least one role is required")
        Set<Role> roles
) {
}
