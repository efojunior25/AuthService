package com.xunim.authservice.controller;

import com.xunim.authservice.config.OpenApiConfig;
import com.xunim.authservice.dto.request.LoginRequest;
import com.xunim.authservice.dto.request.LogoutRequest;
import com.xunim.authservice.dto.request.RefreshTokenRequest;
import com.xunim.authservice.dto.request.RegisterRequest;
import com.xunim.authservice.dto.response.AuthTokenResponse;
import com.xunim.authservice.dto.response.UserResponse;
import com.xunim.authservice.security.AuthenticatedUser;
import com.xunim.authservice.service.AuthService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/auth")
@Tag(name = "Authentication", description = "User registration, login, rotating refresh tokens, and session revocation")
public class AuthController {

    private final AuthService authService;

    public AuthController(AuthService authService) {
        this.authService = authService;
    }

    @PostMapping("/register")
    @Operation(summary = "Register a new user account", description = "Creates a standard user (ROLE_USER) with BCrypt password hashing.")
    public ResponseEntity<UserResponse> register(@Valid @RequestBody RegisterRequest request) {
        return ResponseEntity.status(HttpStatus.CREATED).body(authService.register(request));
    }

    @PostMapping("/login")
    @Operation(summary = "Authenticate user", description = "Validates username or email + password and issues a JWT access token and opaque rotating refresh token.")
    public ResponseEntity<AuthTokenResponse> login(
            @Valid @RequestBody LoginRequest request,
            HttpServletRequest httpRequest) {
        AuthTokenResponse response = authService.login(
                request,
                httpRequest.getHeader(HttpHeaders.USER_AGENT),
                httpRequest.getRemoteAddr());
        return ResponseEntity.ok(response);
    }

    @PostMapping("/refresh")
    @Operation(summary = "Rotate refresh token", description = "Exchanges a valid refresh token for a fresh access + refresh token pair. Reusing a previously rotated token revokes the entire session family.")
    public ResponseEntity<AuthTokenResponse> refresh(
            @Valid @RequestBody RefreshTokenRequest request,
            HttpServletRequest httpRequest) {
        AuthTokenResponse response = authService.refresh(
                request,
                httpRequest.getHeader(HttpHeaders.USER_AGENT),
                httpRequest.getRemoteAddr());
        return ResponseEntity.ok(response);
    }

    @PostMapping("/logout")
    @Operation(summary = "Revoke a single session", description = "Revokes the provided refresh token.")
    public ResponseEntity<Void> logout(@Valid @RequestBody LogoutRequest request) {
        authService.logout(request);
        return ResponseEntity.noContent().build();
    }

    @PostMapping("/logout-all")
    @SecurityRequirement(name = OpenApiConfig.BEARER_SCHEME_NAME)
    @Operation(summary = "Revoke all active sessions", description = "Revokes every active refresh token belonging to the authenticated user.")
    public ResponseEntity<Void> logoutAll(@AuthenticationPrincipal AuthenticatedUser currentUser) {
        authService.logoutAll(currentUser.getId());
        return ResponseEntity.noContent().build();
    }
}
