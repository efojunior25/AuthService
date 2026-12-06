package com.xunim.authservice.integration;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.xunim.authservice.dto.request.LoginRequest;
import com.xunim.authservice.dto.request.LogoutRequest;
import com.xunim.authservice.dto.request.RefreshTokenRequest;
import com.xunim.authservice.dto.request.RegisterRequest;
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
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class AuthFlowIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private RefreshTokenRepository refreshTokenRepository;

    @Autowired
    private RateLimitService rateLimitService;

    @BeforeEach
    void cleanState() {
        refreshTokenRepository.deleteAll();
        userRepository.deleteAll();
        rateLimitService.reset();
    }

    @Test
    void shouldRegisterLoginAndAccessAuthenticatedProfile() throws Exception {
        RegisterRequest register = new RegisterRequest("edson.dev", "Edson.Dev@Example.com", "Str0ng!Pass2026");

        mockMvc.perform(post("/api/v1/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(register)))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.username").value("edson.dev"))
                .andExpect(jsonPath("$.email").value("edson.dev@example.com"))
                .andExpect(jsonPath("$.roles[0]").value("ROLE_USER"));

        // Duplicate email should fail with 409 Conflict
        mockMvc.perform(post("/api/v1/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(
                                new RegisterRequest("other.user", "edson.dev@example.com", "Str0ng!Pass2026"))))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.title").value("Resource Conflict"));

        // Login with email (case-insensitive)
        MvcResult loginResult = mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(
                                new LoginRequest("edson.dev@example.com", "Str0ng!Pass2026"))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.tokenType").value("Bearer"))
                .andExpect(jsonPath("$.accessToken").isNotEmpty())
                .andExpect(jsonPath("$.refreshToken").isNotEmpty())
                .andReturn();

        JsonNode loginJson = objectMapper.readTree(loginResult.getResponse().getContentAsString());
        String accessToken = loginJson.get("accessToken").asText();

        // Authenticated /users/me succeeds with 1 active session
        mockMvc.perform(get("/api/v1/users/me")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + accessToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.username").value("edson.dev"))
                .andExpect(jsonPath("$.activeSessions").value(1));

        // Unauthenticated /users/me fails with 401 RFC 7807
        mockMvc.perform(get("/api/v1/users/me"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.title").value("Unauthorized"));
    }

    @Test
    void shouldRejectWeakPasswordAndInvalidCredentials() throws Exception {
        mockMvc.perform(post("/api/v1/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(
                                new RegisterRequest("weakuser", "weak@example.com", "12345"))))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errors.password").exists());

        registerUser("validuser", "valid@example.com", "Str0ng!Pass2026");

        mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(
                                new LoginRequest("validuser", "Wrong!Pass999"))))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.title").value("Authentication Failed"));
    }

    @Test
    void shouldRotateRefreshTokenAndRevokeEntireFamilyUponReuse() throws Exception {
        registerUser("rotator", "rotator@example.com", "Str0ng!Pass2026");

        JsonNode login = loginUser("rotator", "Str0ng!Pass2026");
        String refreshToken1 = login.get("refreshToken").asText();

        // First rotation succeeds -> returns refreshToken2
        MvcResult rotate1 = mockMvc.perform(post("/api/v1/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new RefreshTokenRequest(refreshToken1))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.accessToken").isNotEmpty())
                .andExpect(jsonPath("$.refreshToken").isNotEmpty())
                .andReturn();

        String refreshToken2 = objectMapper.readTree(rotate1.getResponse().getContentAsString())
                .get("refreshToken").asText();
        assertThat(refreshToken2).isNotEqualTo(refreshToken1);

        // Replay of old refreshToken1 -> reuse detected -> 401 + entire family revoked!
        mockMvc.perform(post("/api/v1/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new RefreshTokenRequest(refreshToken1))))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.detail").value("Refresh token reuse detected. Session family has been revoked."));

        // Legitimate refreshToken2 in the same family must ALSO now be rejected (committed revocation!)
        mockMvc.perform(post("/api/v1/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new RefreshTokenRequest(refreshToken2))))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void shouldSupportSingleLogoutAndLogoutAllAcrossDevices() throws Exception {
        registerUser("multidevice", "multi@example.com", "Str0ng!Pass2026");

        JsonNode deviceA = loginUser("multidevice", "Str0ng!Pass2026");
        JsonNode deviceB = loginUser("multidevice", "Str0ng!Pass2026");
        JsonNode deviceC = loginUser("multidevice", "Str0ng!Pass2026");

        String accessToken = deviceA.get("accessToken").asText();
        String tokenA = deviceA.get("refreshToken").asText();
        String tokenB = deviceB.get("refreshToken").asText();
        String tokenC = deviceC.get("refreshToken").asText();

        // 3 active sessions
        mockMvc.perform(get("/api/v1/users/me")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + accessToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.activeSessions").value(3));

        // Logout device A only
        mockMvc.perform(post("/api/v1/auth/logout")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new LogoutRequest(tokenA))))
                .andExpect(status().isNoContent());

        // Device A token is revoked, Device B still works
        mockMvc.perform(post("/api/v1/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new RefreshTokenRequest(tokenA))))
                .andExpect(status().isUnauthorized());

        mockMvc.perform(post("/api/v1/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new RefreshTokenRequest(tokenB))))
                .andExpect(status().isOk());

        // Logout-all revokes all remaining sessions (including Device C)
        mockMvc.perform(post("/api/v1/auth/logout-all")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + accessToken))
                .andExpect(status().isNoContent());

        mockMvc.perform(post("/api/v1/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new RefreshTokenRequest(tokenC))))
                .andExpect(status().isUnauthorized());
    }

    private void registerUser(String username, String email, String password) throws Exception {
        mockMvc.perform(post("/api/v1/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new RegisterRequest(username, email, password))))
                .andExpect(status().isCreated());
    }

    private JsonNode loginUser(String login, String password) throws Exception {
        MvcResult result = mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new LoginRequest(login, password))))
                .andExpect(status().isOk())
                .andReturn();
        return objectMapper.readTree(result.getResponse().getContentAsString());
    }
}
