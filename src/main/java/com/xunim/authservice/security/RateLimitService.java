package com.xunim.authservice.security;

import com.xunim.authservice.config.SecurityProperties;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.concurrent.ConcurrentHashMap;

@Service
public class RateLimitService {

    private final boolean enabled;
    private final int maxRequests;
    private final Duration window;
    private final Clock clock;
    private final ConcurrentHashMap<String, Deque<Instant>> requestLogs = new ConcurrentHashMap<>();

    @Autowired
    public RateLimitService(SecurityProperties properties) {
        this(properties, Clock.systemUTC());
    }

    RateLimitService(SecurityProperties properties, Clock clock) {
        SecurityProperties.RateLimit cfg = properties.rateLimit();
        this.enabled = cfg != null && cfg.enabled();
        this.maxRequests = cfg != null ? cfg.maxRequests() : 10;
        this.window = Duration.ofSeconds(cfg != null ? cfg.windowSeconds() : 60);
        this.clock = clock;
    }

    public RateLimitDecision check(String key) {
        if (!enabled) {
            return new RateLimitDecision(true, maxRequests, maxRequests, 0);
        }

        Instant now = clock.instant();
        Instant cutoff = now.minus(window);
        Deque<Instant> timestamps = requestLogs.computeIfAbsent(key, ignored -> new ArrayDeque<>());

        synchronized (timestamps) {
            while (!timestamps.isEmpty() && !timestamps.peekFirst().isAfter(cutoff)) {
                timestamps.pollFirst();
            }

            if (timestamps.size() >= maxRequests) {
                Instant oldest = timestamps.peekFirst();
                long retryAfter = oldest == null
                        ? window.toSeconds()
                        : Math.max(1, Duration.between(now, oldest.plus(window)).toSeconds());
                return new RateLimitDecision(false, maxRequests, 0, retryAfter);
            }

            timestamps.addLast(now);
            int remaining = Math.max(0, maxRequests - timestamps.size());
            return new RateLimitDecision(true, maxRequests, remaining, 0);
        }
    }

    public void reset() {
        requestLogs.clear();
    }

    public record RateLimitDecision(
            boolean allowed,
            int limit,
            int remaining,
            long retryAfterSeconds
    ) {
    }
}
