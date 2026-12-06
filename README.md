# AuthService — Microsserviço de Autenticação e Autorização (Java 21 + Spring Boot 3)

[![CI](https://github.com/efojunior25/AuthService/actions/workflows/ci.yml/badge.svg)](https://github.com/efojunior25/AuthService/actions/workflows/ci.yml)
![Java 21](https://img.shields.io/badge/Java-21-ED8B00?logo=openjdk&logoColor=white)
![Spring Boot 3.5](https://img.shields.io/badge/Spring%20Boot-3.5-6DB33F?logo=springboot&logoColor=white)
![PostgreSQL 16](https://img.shields.io/badge/PostgreSQL-16-4169E1?logo=postgresql&logoColor=white)
![Flyway](https://img.shields.io/badge/Flyway-Migrations-CC0200)
![Docker](https://img.shields.io/badge/Docker-Multi--Stage-2496ED?logo=docker&logoColor=white)

Microsserviço backend de autenticação e autorização construído em **Java 21** e **Spring Boot 3.5**, projetado com práticas de segurança de produção: **Access Tokens JWT stateless de curta duração**, **Refresh Tokens opacos com rotação automática e detecção de reuso (Token Family Revocation)**, **RBAC com `@EnableMethodSecurity`**, **Rate Limiting por janela deslizante**, **migrations Flyway**, **erros padronizados RFC 7807 (`ProblemDetail`)** e documentação interativa **OpenAPI 3 / Swagger UI**.

> **English Summary:** Production-grade Authentication & Authorization microservice built with Java 21, Spring Boot 3.5, Spring Security 6, PostgreSQL, and Flyway. Implements stateless short-lived HS256 JWT access tokens, SHA-256 hashed rotating opaque refresh tokens with automatic token-family revocation upon reuse detection, role-based access control (`ROLE_USER` / `ROLE_ADMIN`), sliding-window HTTP rate limiting (`429 Too Many Requests`), RFC 7807 `ProblemDetail` error handling, OpenAPI 3 / Swagger UI, multi-stage Docker build, and GitHub Actions CI.

---

## Arquitetura e Fluxo de Rotação de Tokens

```mermaid
sequenceDiagram
    autonumber
    participant C as Cliente
    participant RL as AuthRateLimitFilter
    participant API as AuthService API
    participant DB as PostgreSQL (Flyway)

    C->>RL: POST /api/v1/auth/login
    RL->>API: Permitido (X-RateLimit-Remaining)
    API->>DB: Valida BCrypt + cria RefreshToken (SHA-256 hash, family_id)
    API-->>C: 200 OK (JWT Access Token 15m + Refresh Token opaco 7d)

    C->>API: GET /api/v1/users/me (Authorization: Bearer JWT)
    API-->>C: 200 OK (Perfil + sessões ativas)

    C->>RL: POST /api/v1/auth/refresh (refresh_token_1)
    RL->>API: Permitido
    API->>DB: Valida hash -> revoga token_1 -> emite token_2 (mesmo family_id)
    API-->>C: 200 OK (Novo JWT + refresh_token_2)

    Note over C,DB: Cenário de roubo / replay de token já rotacionado
    C->>API: POST /api/v1/auth/refresh (refresh_token_1 reutilizado!)
    API->>DB: Detecta revoked_at != null -> revoga TODA a família (family_id)
    API-->>C: 401 Unauthorized (ProblemDetail: Refresh token reuse detected)
```

---

## Controles de Segurança Implementados

- **Hashing forte de senhas:** `BCryptPasswordEncoder` (custo configurável, padrão `12` em produção) + política de complexidade via Bean Validation.
- **JWT Access Token stateless (JJWT 0.12):** assinatura `HS256` com validação fail-fast de entropia mínima (`>= 32 bytes`), claims explícitas (`sub`, `username`, `email`, `roles`, `iss`, `jti`, `iat`, `exp`) e TTL curto (15 min por padrão).
- **Refresh Tokens opacos com rotação e detecção de reuso:** gerados com `SecureRandom` (256 bits), persistidos no banco **somente como digest SHA-256** (nunca em texto puro). A reutilização de um token já rotacionado revoga automaticamente toda a família de sessões (`family_id`) em transação preservada (`noRollbackFor`).
- **Controle de acesso baseado em papéis (RBAC):** `@EnableMethodSecurity` + `@PreAuthorize("hasRole('ADMIN')")` nas rotas administrativas. Desabilitar uma conta revoga imediatamente todos os seus refresh tokens ativos.
- **Rate Limiting por janela deslizante:** filtro dedicado (`AuthRateLimitFilter`) protegendo `/login`, `/register` e `/refresh` por IP com cabeçalhos `X-RateLimit-Limit`, `X-RateLimit-Remaining`, `Retry-After` e resposta `429 Too Many Requests` (RFC 7807).
- **Respostas de erro padronizadas (RFC 7807):** `ProblemDetail` (`application/problem+json`) consistente tanto em exceções de domínio quanto em falhas de autenticação (`401`) e autorização (`403`).

---

## Endpoints Principais

| Método | Rota | Acesso | Descrição |
| :--- | :--- | :--- | :--- |
| `POST` | `/api/v1/auth/register` | Público (Rate-limited) | Cadastra novo usuário (`ROLE_USER`) |
| `POST` | `/api/v1/auth/login` | Público (Rate-limited) | Autentica por `username` ou `email` e retorna Access + Refresh Token |
| `POST` | `/api/v1/auth/refresh` | Público (Rate-limited) | Rotaciona refresh token e emite novo par de tokens |
| `POST` | `/api/v1/auth/logout` | Público | Revoga um refresh token específico |
| `POST` | `/api/v1/auth/logout-all` | Autenticado (Bearer) | Revoga todas as sessões ativas do usuário autenticado |
| `GET` | `/api/v1/users/me` | Autenticado (Bearer) | Retorna perfil do usuário autenticado e total de sessões ativas |
| `GET` | `/api/v1/admin/users` | `ROLE_ADMIN` | Lista usuários com paginação |
| `PATCH` | `/api/v1/admin/users/{id}/roles` | `ROLE_ADMIN` | Atualiza papéis (`ROLE_USER`, `ROLE_ADMIN`) de um usuário |
| `PATCH` | `/api/v1/admin/users/{id}/status` | `ROLE_ADMIN` | Ativa/desativa conta (desativação revoga sessões ativas) |
| `GET` | `/swagger-ui.html` | Público | Documentação interativa OpenAPI 3 |
| `GET` | `/actuator/health` | Público | Health check da aplicação |

---

## Como Executar

### 1. Com Docker Compose (PostgreSQL 16 + AuthService)

```bash
cp .env.example .env
# Edite JWT_SECRET e DB_PASSWORD no arquivo .env antes de subir em ambiente compartilhado
docker compose up --build
```

Acesse o Swagger UI em: `http://localhost:8080/swagger-ui.html`

### 2. Testes Automatizados e Cobertura (sem precisar de PostgreSQL local)

A suíte executa migrations reais do **Flyway** + validação estrita do schema (`ddl-auto: validate`) sobre **H2 em modo PostgreSQL**, cobrindo testes unitários e testes de integração `MockMvc` ponta a ponta:

```bash
mvn -B clean verify
```

O relatório de cobertura **JaCoCo** é gerado em `target/site/jacoco/index.html`.

---

## Exemplo Rápido via `curl`

```bash
# 1. Cadastro
curl -X POST http://localhost:8080/api/v1/auth/register \
  -H "Content-Type: application/json" \
  -d '{"username":"edson.oliveira","email":"edson@example.com","password":"Str0ng!Pass2026"}'

# 2. Login
curl -X POST http://localhost:8080/api/v1/auth/login \
  -H "Content-Type: application/json" \
  -d '{"login":"edson@example.com","password":"Str0ng!Pass2026"}'

# 3. Consultar perfil autenticado
curl http://localhost:8080/api/v1/users/me \
  -H "Authorization: Bearer <ACCESS_TOKEN>"

# 4. Rotacionar refresh token
curl -X POST http://localhost:8080/api/v1/auth/refresh \
  -H "Content-Type: application/json" \
  -d '{"refreshToken":"<REFRESH_TOKEN>"}'
```

---

## Estrutura do Projeto

```text
src/
├── main/
│   ├── java/com/xunim/authservice/
│   │   ├── config/          # SecurityConfig, OpenApiConfig, Properties, BootstrapAdminRunner
│   │   ├── controller/      # AuthController, UserController, AdminUserController
│   │   ├── domain/          # Entidades JPA (User, RefreshToken) e Role enum
│   │   ├── dto/             # Java 21 records de request e response
│   │   ├── exception/       # GlobalExceptionHandler (RFC 7807 ProblemDetail)
│   │   ├── repository/      # Spring Data JPA repositories
│   │   ├── security/        # JwtService, TokenHashService, RateLimitService, Filters
│   │   └── service/         # AuthService, RefreshTokenService, UserManagementService
│   └── resources/
│       ├── application.yml
│       └── db/migration/V1__init_schema.sql
└── test/
    ├── java/com/xunim/authservice/
    │   ├── security/        # Testes unitários determinísticos (JwtService, RateLimitService, TokenHashService)
    │   └── integration/     # Testes ponta a ponta MockMvc (Auth, Refresh Reuse, RBAC, RateLimit)
    └── resources/application-test.yml
```
