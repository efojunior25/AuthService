package com.xunim.authservice.dto.response;

import com.xunim.authservice.domain.entity.User;
import com.xunim.authservice.domain.enums.Role;

import java.time.Instant;
import java.util.Set;
import java.util.UUID;

public record UserResponse(
        UUID id,
        String username,
        String email,
        boolean enabled,
        Set<Role> roles,
        Instant createdAt
) {
    public static UserResponse from(User user) {
        return new UserResponse(
                user.getId(),
                user.getUsername(),
                user.getEmail(),
                user.isEnabled(),
                Set.copyOf(user.getRoles()),
                user.getCreatedAt());
    }
}
