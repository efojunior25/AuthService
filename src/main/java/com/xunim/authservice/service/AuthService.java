package com.xunim.authservice.service;

import com.xunim.authservice.domain.entity.User;
import com.xunim.authservice.domain.enums.Role;
import com.xunim.authservice.dto.request.LoginRequest;
import com.xunim.authservice.dto.request.LogoutRequest;
import com.xunim.authservice.dto.request.RefreshTokenRequest;
import com.xunim.authservice.dto.request.RegisterRequest;
import com.xunim.authservice.dto.response.AuthTokenResponse;
import com.xunim.authservice.dto.response.UserResponse;
import com.xunim.authservice.exception.InvalidTokenException;
import com.xunim.authservice.exception.ResourceAlreadyExistsException;
import com.xunim.authservice.repository.UserRepository;
import com.xunim.authservice.security.AuthenticatedUser;
import com.xunim.authservice.security.JwtService;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.EnumSet;
import java.util.Locale;
import java.util.UUID;

@Service
public class AuthService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final AuthenticationManager authenticationManager;
    private final JwtService jwtService;
    private final RefreshTokenService refreshTokenService;

    public AuthService(
            UserRepository userRepository,
            PasswordEncoder passwordEncoder,
            AuthenticationManager authenticationManager,
            JwtService jwtService,
            RefreshTokenService refreshTokenService) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.authenticationManager = authenticationManager;
        this.jwtService = jwtService;
        this.refreshTokenService = refreshTokenService;
    }

    @Transactional
    public UserResponse register(RegisterRequest request) {
        String normalizedUsername = request.username().trim();
        String normalizedEmail = request.email().trim().toLowerCase(Locale.ROOT);

        if (userRepository.existsByUsernameIgnoreCase(normalizedUsername)) {
            throw new ResourceAlreadyExistsException("Username is already taken.");
        }
        if (userRepository.existsByEmailIgnoreCase(normalizedEmail)) {
            throw new ResourceAlreadyExistsException("Email is already registered.");
        }

        User user = new User(
                normalizedUsername,
                normalizedEmail,
                passwordEncoder.encode(request.password()),
                EnumSet.of(Role.ROLE_USER));

        User saved = userRepository.save(user);
        return UserResponse.from(saved);
    }

    @Transactional
    public AuthTokenResponse login(LoginRequest request, String userAgent, String ipAddress) {
        Authentication authentication = authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(request.login().trim(), request.password()));

        AuthenticatedUser principal = (AuthenticatedUser) authentication.getPrincipal();
        User user = userRepository.findById(principal.getId())
                .orElseThrow(() -> new InvalidTokenException("Authenticated user no longer exists."));

        String accessToken = jwtService.generateAccessToken(user);
        String refreshToken = refreshTokenService.issueNewFamily(user, userAgent, ipAddress);

        return AuthTokenResponse.bearer(
                accessToken,
                jwtService.getAccessTokenTtlSeconds(),
                refreshToken,
                UserResponse.from(user));
    }

    public AuthTokenResponse refresh(RefreshTokenRequest request, String userAgent, String ipAddress) {
        RefreshTokenService.RotationResult rotated =
                refreshTokenService.rotate(request.refreshToken().trim(), userAgent, ipAddress);

        String accessToken = jwtService.generateAccessToken(rotated.user());
        return AuthTokenResponse.bearer(
                accessToken,
                jwtService.getAccessTokenTtlSeconds(),
                rotated.newRefreshToken(),
                UserResponse.from(rotated.user()));
    }

    public void logout(LogoutRequest request) {
        refreshTokenService.revokeSingleToken(request.refreshToken().trim());
    }

    public void logoutAll(UUID userId) {
        refreshTokenService.revokeAllForUser(userId);
    }
}
