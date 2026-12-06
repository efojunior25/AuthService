package com.xunim.authservice.service;

import com.xunim.authservice.domain.entity.User;
import com.xunim.authservice.domain.enums.Role;
import com.xunim.authservice.dto.response.UserProfileResponse;
import com.xunim.authservice.dto.response.UserResponse;
import com.xunim.authservice.exception.ResourceNotFoundException;
import com.xunim.authservice.repository.UserRepository;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.Set;
import java.util.UUID;

@Service
public class UserManagementService {

    private final UserRepository userRepository;
    private final RefreshTokenService refreshTokenService;

    public UserManagementService(UserRepository userRepository, RefreshTokenService refreshTokenService) {
        this.userRepository = userRepository;
        this.refreshTokenService = refreshTokenService;
    }

    @Transactional(readOnly = true)
    public UserProfileResponse getCurrentUserProfile(UUID userId) {
        User user = findUserOrThrow(userId);
        long activeSessions = refreshTokenService.countActiveSessions(userId);
        return UserProfileResponse.from(user, activeSessions);
    }

    @Transactional(readOnly = true)
    public Page<UserResponse> listUsers(Pageable pageable) {
        return userRepository.findAll(pageable).map(UserResponse::from);
    }

    @Transactional
    public UserResponse updateRoles(UUID userId, Set<Role> roles) {
        User user = findUserOrThrow(userId);
        user.setRoles(roles);
        return UserResponse.from(userRepository.save(user));
    }

    @Transactional
    public UserResponse updateStatus(UUID userId, boolean enabled) {
        User user = findUserOrThrow(userId);
        user.setEnabled(enabled);
        User saved = userRepository.save(user);
        if (!enabled) {
            refreshTokenService.revokeAllForUser(userId);
        }
        return UserResponse.from(saved);
    }

    private User findUserOrThrow(UUID userId) {
        return userRepository.findById(userId)
                .orElseThrow(() -> new ResourceNotFoundException("User not found: " + userId));
    }
}
