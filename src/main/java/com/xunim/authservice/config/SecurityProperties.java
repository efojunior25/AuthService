package com.xunim.authservice.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.util.List;

@ConfigurationProperties(prefix = "app.security")
public record SecurityProperties(
        int bcryptStrength,
        Jwt jwt,
        RateLimit rateLimit,
        Cors cors
) {
    public record Jwt(
            String secret,
            String issuer,
            long accessTokenTtlSeconds,
            long refreshTokenTtlSeconds
    ) {
    }

    public record RateLimit(
            boolean enabled,
            int maxRequests,
            long windowSeconds,
            boolean trustProxyHeaders
    ) {
    }

    public record Cors(
            List<String> allowedOrigins
    ) {
    }
}
