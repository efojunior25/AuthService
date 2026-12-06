package com.xunim.authservice.security;

import com.xunim.authservice.config.SecurityProperties;
import com.xunim.authservice.domain.entity.User;
import com.xunim.authservice.domain.enums.Role;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.EnumSet;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class JwtServiceTest {

    private static final String VALID_SECRET = "unit-test-secret-key-with-more-than-32-characters-2026!";

    @Test
    void shouldRejectSecretShorterThan32Bytes() {
        SecurityProperties props = propertiesWith("too-short-secret", "auth-service", 300);

        assertThatThrownBy(() -> new JwtService(props))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("at least 32 bytes");
    }

    @Test
    void shouldGenerateAndParseValidAccessToken() {
        Instant fixedNow = Instant.parse("2026-12-05T12:00:00Z");
        Clock clock = Clock.fixed(fixedNow, ZoneOffset.UTC);
        JwtService jwtService = new JwtService(propertiesWith(VALID_SECRET, "auth-service", 900), clock);

        User user = createUserWithId(UUID.randomUUID(), "edson", "edson@example.com",
                EnumSet.of(Role.ROLE_USER, Role.ROLE_ADMIN));

        String token = jwtService.generateAccessToken(user);
        Optional<AuthenticatedUser> parsed = jwtService.parseAccessToken(token);

        assertThat(parsed).isPresent();
        assertThat(parsed.get().getId()).isEqualTo(user.getId());
        assertThat(parsed.get().getUsername()).isEqualTo("edson");
        assertThat(parsed.get().getEmail()).isEqualTo("edson@example.com");
        assertThat(parsed.get().getRoles()).containsExactlyInAnyOrder(Role.ROLE_USER, Role.ROLE_ADMIN);
    }

    @Test
    void shouldRejectExpiredToken() {
        Instant issuedAt = Instant.parse("2026-12-05T12:00:00Z");
        SecurityProperties props = propertiesWith(VALID_SECRET, "auth-service", 60);

        JwtService issuerService = new JwtService(props, Clock.fixed(issuedAt, ZoneOffset.UTC));
        JwtService laterValidator = new JwtService(props, Clock.fixed(issuedAt.plusSeconds(120), ZoneOffset.UTC));

        User user = createUserWithId(UUID.randomUUID(), "alice", "alice@example.com", EnumSet.of(Role.ROLE_USER));
        String token = issuerService.generateAccessToken(user);

        assertThat(laterValidator.parseAccessToken(token)).isEmpty();
    }

    @Test
    void shouldRejectTokenSignedWithDifferentSecretOrTampered() {
        Clock clock = Clock.fixed(Instant.parse("2026-12-05T12:00:00Z"), ZoneOffset.UTC);
        JwtService issuerService = new JwtService(propertiesWith(VALID_SECRET, "auth-service", 300), clock);
        JwtService otherSecretService = new JwtService(
                propertiesWith("another-completely-different-secret-key-at-least-32-bytes!", "auth-service", 300),
                clock);

        User user = createUserWithId(UUID.randomUUID(), "bob", "bob@example.com", EnumSet.of(Role.ROLE_USER));
        String token = issuerService.generateAccessToken(user);

        assertThat(otherSecretService.parseAccessToken(token)).isEmpty();
        assertThat(issuerService.parseAccessToken(token + "tampered")).isEmpty();
    }

    private SecurityProperties propertiesWith(String secret, String issuer, long ttlSeconds) {
        return new SecurityProperties(
                4,
                new SecurityProperties.Jwt(secret, issuer, ttlSeconds, 3600),
                new SecurityProperties.RateLimit(true, 10, 60, false),
                new SecurityProperties.Cors(List.of("http://localhost:3000")));
    }

    private User createUserWithId(UUID id, String username, String email, EnumSet<Role> roles) {
        User user = new User(username, email, "hashed", roles);
        ReflectionTestUtils.setField(user, "id", id);
        return user;
    }
}
