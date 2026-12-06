package com.xunim.authservice.security;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class TokenHashServiceTest {

    private final TokenHashService tokenHashService = new TokenHashService();

    @Test
    void shouldGenerateUniqueHighEntropyOpaqueTokensAndDeterministicSha256Hex() {
        String tokenA = tokenHashService.generateOpaqueToken();
        String tokenB = tokenHashService.generateOpaqueToken();

        assertThat(tokenA).isNotBlank().hasSizeGreaterThanOrEqualTo(43);
        assertThat(tokenA).isNotEqualTo(tokenB);

        String hash1 = tokenHashService.sha256Hex(tokenA);
        String hash2 = tokenHashService.sha256Hex(tokenA);
        String hashB = tokenHashService.sha256Hex(tokenB);

        assertThat(hash1).hasSize(64).isEqualTo(hash2).isNotEqualTo(hashB);
    }
}
