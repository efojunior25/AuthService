package com.xunim.authservice.integration;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.xunim.authservice.domain.entity.User;
import com.xunim.authservice.domain.enums.Role;
import com.xunim.authservice.dto.request.LoginRequest;
import com.xunim.authservice.dto.request.RefreshTokenRequest;
import com.xunim.authservice.dto.request.UpdateUserRolesRequest;
import com.xunim.authservice.dto.request.UpdateUserStatusRequest;
import com.xunim.authservice.repository.RefreshTokenRepository;
import com.xunim.authservice.repository.UserRepository;
import com.xunim.authservice.security.RateLimitService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import java.util.EnumSet;
import java.util.Set;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@TestPropertySource(properties = {
        "app.security.rate-limit.max-requests=3",
        "app.security.rate-limit.window-seconds=60"
})
class RbacAndRateLimitIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private RefreshTokenRepository refreshTokenRepository;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @Autowired
    private RateLimitService rateLimitService;

    private User regularUser;
    private User adminUser;

    @BeforeEach
    void setUp() {
        refreshTokenRepository.deleteAll();
        userRepository.deleteAll();
        rateLimitService.reset();

        regularUser = userRepository.save(new User(
                "regular",
                "regular@example.com",
                passwordEncoder.encode("Str0ng!Pass2026"),
                EnumSet.of(Role.ROLE_USER)));

        adminUser = userRepository.save(new User(
                "admin",
                "admin@example.com",
                passwordEncoder.encode("Adm1n!Pass2026"),
                EnumSet.of(Role.ROLE_USER, Role.ROLE_ADMIN)));
    }

    @Test
    void shouldEnforceRbacOnAdminEndpointsAndRevokeTokensWhenDisablingUser() throws Exception {
        JsonNode userLogin = loginAs("regular", "Str0ng!Pass2026", "10.1.0.1");
        JsonNode adminLogin = loginAs("admin", "Adm1n!Pass2026", "10.1.0.2");

        String userAccessToken = userLogin.get("accessToken").asText();
        String userRefreshToken = userLogin.get("refreshToken").asText();
        String adminAccessToken = adminLogin.get("accessToken").asText();

        // Standard user receives 403 Forbidden on admin routes
        mockMvc.perform(get("/api/v1/admin/users")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + userAccessToken))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.title").value("Access Denied"));

        // Admin lists users successfully
        mockMvc.perform(get("/api/v1/admin/users")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + adminAccessToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalElements").value(2));

        // Admin updates roles for regular user
        mockMvc.perform(patch("/api/v1/admin/users/{id}/roles", regularUser.getId())
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + adminAccessToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(
                                new UpdateUserRolesRequest(Set.of(Role.ROLE_USER, Role.ROLE_ADMIN)))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.roles.length()").value(2));

        // Admin disables regular user -> active refresh token must immediately fail
        mockMvc.perform(patch("/api/v1/admin/users/{id}/status", regularUser.getId())
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + adminAccessToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new UpdateUserStatusRequest(false))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.enabled").value(false));

        mockMvc.perform(post("/api/v1/auth/refresh")
                        .header("X-Forwarded-For", "10.1.0.3")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new RefreshTokenRequest(userRefreshToken))))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void shouldReturn429TooManyRequestsWhenRateLimitExceeded() throws Exception {
        String payload = objectMapper.writeValueAsString(new LoginRequest("regular", "Wrong!Pass123"));

        for (int i = 1; i <= 3; i++) {
            mockMvc.perform(post("/api/v1/auth/login")
                            .header("X-Forwarded-For", "203.0.113.55")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(payload))
                    .andExpect(status().isUnauthorized())
                    .andExpect(header().string("X-RateLimit-Limit", "3"))
                    .andExpect(header().string("X-RateLimit-Remaining", String.valueOf(3 - i)));
        }

        // 4th request from same IP triggers 429
        mockMvc.perform(post("/api/v1/auth/login")
                        .header("X-Forwarded-For", "203.0.113.55")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(payload))
                .andExpect(status().isTooManyRequests())
                .andExpect(header().exists("Retry-After"))
                .andExpect(header().string("X-RateLimit-Remaining", "0"))
                .andExpect(jsonPath("$.title").value("Rate Limit Exceeded"));
    }

    @Test
    void shouldExposeHealthAndOpenApiDocsPublicly() throws Exception {
        mockMvc.perform(get("/actuator/health"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("UP"));

        mockMvc.perform(get("/v3/api-docs"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.info.title").value("AuthService API"));
    }

    private JsonNode loginAs(String login, String password, String clientIp) throws Exception {
        MvcResult result = mockMvc.perform(post("/api/v1/auth/login")
                        .header("X-Forwarded-For", clientIp)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new LoginRequest(login, password))))
                .andExpect(status().isOk())
                .andReturn();
        return objectMapper.readTree(result.getResponse().getContentAsString());
    }
}
