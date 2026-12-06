package com.xunim.authservice.security;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.xunim.authservice.config.SecurityProperties;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ProblemDetail;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.net.URI;
import java.time.Instant;
import java.util.Set;

@Component
public class AuthRateLimitFilter extends OncePerRequestFilter {

    private static final Set<String> PROTECTED_PATHS = Set.of(
            "/api/v1/auth/login",
            "/api/v1/auth/register",
            "/api/v1/auth/refresh");

    private final RateLimitService rateLimitService;
    private final ObjectMapper objectMapper;
    private final boolean trustProxyHeaders;

    public AuthRateLimitFilter(
            RateLimitService rateLimitService,
            ObjectMapper objectMapper,
            SecurityProperties properties) {
        this.rateLimitService = rateLimitService;
        this.objectMapper = objectMapper;
        this.trustProxyHeaders = properties.rateLimit() != null && properties.rateLimit().trustProxyHeaders();
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        return !"POST".equalsIgnoreCase(request.getMethod())
                || !PROTECTED_PATHS.contains(request.getRequestURI());
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain) throws ServletException, IOException {

        String clientKey = resolveClientIp(request) + ":" + request.getRequestURI();
        RateLimitService.RateLimitDecision decision = rateLimitService.check(clientKey);

        response.setHeader("X-RateLimit-Limit", String.valueOf(decision.limit()));
        response.setHeader("X-RateLimit-Remaining", String.valueOf(decision.remaining()));

        if (!decision.allowed()) {
            response.setStatus(HttpStatus.TOO_MANY_REQUESTS.value());
            response.setHeader("Retry-After", String.valueOf(decision.retryAfterSeconds()));
            response.setContentType(MediaType.APPLICATION_PROBLEM_JSON_VALUE);

            ProblemDetail problem = ProblemDetail.forStatusAndDetail(
                    HttpStatus.TOO_MANY_REQUESTS,
                    "Too many requests. Please wait before trying again.");
            problem.setTitle("Rate Limit Exceeded");
            problem.setType(URI.create("https://authservice.dev/problems/rate-limit-exceeded"));
            problem.setInstance(URI.create(request.getRequestURI()));
            problem.setProperty("retryAfterSeconds", decision.retryAfterSeconds());
            problem.setProperty("timestamp", Instant.now().toString());

            objectMapper.writeValue(response.getOutputStream(), problem);
            return;
        }

        filterChain.doFilter(request, response);
    }

    private String resolveClientIp(HttpServletRequest request) {
        if (trustProxyHeaders) {
            String forwarded = request.getHeader("X-Forwarded-For");
            if (forwarded != null && !forwarded.isBlank()) {
                return forwarded.split(",")[0].trim();
            }
        }
        return request.getRemoteAddr() != null ? request.getRemoteAddr() : "unknown";
    }
}
