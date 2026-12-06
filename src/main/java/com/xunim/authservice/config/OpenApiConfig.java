package com.xunim.authservice.config;

import io.swagger.v3.oas.models.Components;
import io.swagger.v3.oas.models.OpenAPI;
import io.swagger.v3.oas.models.info.Contact;
import io.swagger.v3.oas.models.info.Info;
import io.swagger.v3.oas.models.security.SecurityScheme;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
public class OpenApiConfig {

    public static final String BEARER_SCHEME_NAME = "bearerAuth";

    @Bean
    public OpenAPI authServiceOpenAPI() {
        return new OpenAPI()
                .info(new Info()
                        .title("AuthService API")
                        .version("1.0.0")
                        .description("Authentication & Authorization microservice featuring stateless JWT access tokens, "
                                + "rotating opaque refresh tokens with reuse detection, RBAC, and sliding-window rate limiting.")
                        .contact(new Contact()
                                .name("Edson Oliveira")
                                .url("https://github.com/efojunior25")))
                .components(new Components()
                        .addSecuritySchemes(BEARER_SCHEME_NAME, new SecurityScheme()
                                .type(SecurityScheme.Type.HTTP)
                                .scheme("bearer")
                                .bearerFormat("JWT")
                                .description("Provide the JWT access token issued by /api/v1/auth/login or /api/v1/auth/refresh")));
    }
}
