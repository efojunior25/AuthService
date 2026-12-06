package com.xunim.authservice.security;

import com.xunim.authservice.config.SecurityProperties;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;

class RateLimitServiceTest {

    @Test
    void shouldAllowWithinLimitDenyExcessAndRecoverAfterWindow() {
        AtomicReference<Instant> currentTime = new AtomicReference<>(Instant.parse("2026-12-05T12:00:00Z"));
        Clock mutableClock = new Clock() {
            @Override
            public ZoneId getZone() {
                return ZoneOffset.UTC;
            }

            @Override
            public Clock withZone(ZoneId zone) {
                return this;
            }

            @Override
            public Instant instant() {
                return currentTime.get();
            }
        };

        SecurityProperties props = new SecurityProperties(
                4,
                new SecurityProperties.Jwt("unit-test-secret-key-with-more-than-32-characters-2026!", "auth", 300, 3600),
                new SecurityProperties.RateLimit(true, 2, 60, false),
                new SecurityProperties.Cors(List.of()));

        RateLimitService limiter = new RateLimitService(props, mutableClock);

        RateLimitService.RateLimitDecision first = limiter.check("10.0.0.1:/login");
        RateLimitService.RateLimitDecision second = limiter.check("10.0.0.1:/login");
        RateLimitService.RateLimitDecision third = limiter.check("10.0.0.1:/login");
        RateLimitService.RateLimitDecision otherClient = limiter.check("10.0.0.2:/login");

        assertThat(first.allowed()).isTrue();
        assertThat(first.remaining()).isEqualTo(1);
        assertThat(second.allowed()).isTrue();
        assertThat(second.remaining()).isZero();
        assertThat(third.allowed()).isFalse();
        assertThat(third.retryAfterSeconds()).isPositive();
        assertThat(otherClient.allowed()).isTrue();

        currentTime.set(currentTime.get().plusSeconds(61));
        RateLimitService.RateLimitDecision afterWindow = limiter.check("10.0.0.1:/login");
        assertThat(afterWindow.allowed()).isTrue();
        assertThat(afterWindow.remaining()).isEqualTo(1);
    }
}
