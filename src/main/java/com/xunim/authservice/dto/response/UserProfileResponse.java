package com.xunim.authservice.dto.response;

import com.xunim.authservice.domain.entity.User;
import com.xunim.authservice.domain.enums.Role;

import java.time.Instant;
import java.util.Set;
import java.util.UUID;

public record UserProfileResponse(
        UUID id,
        String username,
        String email,
        boolean enabled,
        Set<Role> roles,
        long activeSessions,
        Instant createdAt
) {
    public static UserProfileResponse from(User user, long activeSessions) {
        return new UserProfileResponse(
                user.getId(),
                user.getUsername(),
                user.getEmail(),
                user.isEnabled(),
                Set.copyOf(user.getRoles()),
                activeSessions,
                user.getCreatedAt());
    }
}
