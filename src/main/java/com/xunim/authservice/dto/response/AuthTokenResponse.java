package com.xunim.authservice.dto.response;

public record AuthTokenResponse(
        String tokenType,
        String accessToken,
        long expiresIn,
        String refreshToken,
        UserResponse user
) {
    public static AuthTokenResponse bearer(
            String accessToken,
            long expiresInSeconds,
            String refreshToken,
            UserResponse user) {
        return new AuthTokenResponse("Bearer", accessToken, expiresInSeconds, refreshToken, user);
    }
}
