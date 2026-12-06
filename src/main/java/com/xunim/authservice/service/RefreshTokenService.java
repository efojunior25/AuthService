package com.xunim.authservice.service;

import com.xunim.authservice.config.SecurityProperties;
import com.xunim.authservice.domain.entity.RefreshToken;
import com.xunim.authservice.domain.entity.User;
import com.xunim.authservice.exception.InvalidTokenException;
import com.xunim.authservice.repository.RefreshTokenRepository;
import com.xunim.authservice.security.TokenHashService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.time.Instant;
import java.util.UUID;

@Service
public class RefreshTokenService {

    private static final Logger log = LoggerFactory.getLogger(RefreshTokenService.class);

    private final RefreshTokenRepository refreshTokenRepository;
    private final TokenHashService tokenHashService;
    private final long refreshTokenTtlSeconds;
    private final Clock clock;

    @Autowired
    public RefreshTokenService(
            RefreshTokenRepository refreshTokenRepository,
            TokenHashService tokenHashService,
            SecurityProperties properties) {
        this(refreshTokenRepository, tokenHashService, properties, Clock.systemUTC());
    }

    RefreshTokenService(
            RefreshTokenRepository refreshTokenRepository,
            TokenHashService tokenHashService,
            SecurityProperties properties,
            Clock clock) {
        this.refreshTokenRepository = refreshTokenRepository;
        this.tokenHashService = tokenHashService;
        this.refreshTokenTtlSeconds = properties.jwt().refreshTokenTtlSeconds();
        this.clock = clock;
    }

    @Transactional
    public String issueNewFamily(User user, String userAgent, String ipAddress) {
        return createToken(user, UUID.randomUUID(), userAgent, ipAddress);
    }

    @Transactional(noRollbackFor = InvalidTokenException.class)
    public RotationResult rotate(String rawRefreshToken, String userAgent, String ipAddress) {
        String tokenHash = tokenHashService.sha256Hex(rawRefreshToken);
        RefreshToken existing = refreshTokenRepository.findByTokenHashWithUser(tokenHash)
                .orElseThrow(() -> new InvalidTokenException("Refresh token is invalid."));

        Instant now = clock.instant();

        if (existing.isRevoked()) {
            int revokedCount = refreshTokenRepository.revokeAllActiveByFamilyId(existing.getFamilyId(), now);
            log.warn("Refresh token reuse detected for user={} family={} — revoked {} active token(s)",
                    existing.getUser().getId(), existing.getFamilyId(), revokedCount);
            throw new InvalidTokenException("Refresh token reuse detected. Session family has been revoked.");
        }

        if (existing.isExpired(now)) {
            existing.revoke(now, null);
            refreshTokenRepository.save(existing);
            throw new InvalidTokenException("Refresh token has expired.");
        }

        User user = existing.getUser();
        if (!user.isEnabled()) {
            refreshTokenRepository.revokeAllActiveByUserId(user.getId(), now);
            throw new InvalidTokenException("User account is disabled.");
        }

        String nextRawToken = tokenHashService.generateOpaqueToken();
        String nextTokenHash = tokenHashService.sha256Hex(nextRawToken);

        existing.revoke(now, nextTokenHash);
        refreshTokenRepository.save(existing);

        RefreshToken replacement = new RefreshToken(
                user,
                existing.getFamilyId(),
                nextTokenHash,
                now,
                now.plusSeconds(refreshTokenTtlSeconds),
                truncate(userAgent, 255),
                truncate(ipAddress, 64));
        refreshTokenRepository.save(replacement);

        return new RotationResult(user, nextRawToken);
    }

    @Transactional
    public void revokeSingleToken(String rawRefreshToken) {
        if (rawRefreshToken == null || rawRefreshToken.isBlank()) {
            return;
        }
        String tokenHash = tokenHashService.sha256Hex(rawRefreshToken);
        refreshTokenRepository.findByTokenHashWithUser(tokenHash).ifPresent(token -> {
            if (!token.isRevoked()) {
                token.revoke(clock.instant(), null);
                refreshTokenRepository.save(token);
            }
        });
    }

    @Transactional
    public int revokeAllForUser(UUID userId) {
        return refreshTokenRepository.revokeAllActiveByUserId(userId, clock.instant());
    }

    @Transactional(readOnly = true)
    public long countActiveSessions(UUID userId) {
        return refreshTokenRepository.countActiveByUserId(userId, clock.instant());
    }

    private String createToken(User user, UUID familyId, String userAgent, String ipAddress) {
        Instant now = clock.instant();
        String rawToken = tokenHashService.generateOpaqueToken();
        String tokenHash = tokenHashService.sha256Hex(rawToken);

        RefreshToken entity = new RefreshToken(
                user,
                familyId,
                tokenHash,
                now,
                now.plusSeconds(refreshTokenTtlSeconds),
                truncate(userAgent, 255),
                truncate(ipAddress, 64));
        refreshTokenRepository.save(entity);
        return rawToken;
    }

    private String truncate(String value, int maxLength) {
        if (value == null) {
            return null;
        }
        return value.length() <= maxLength ? value : value.substring(0, maxLength);
    }

    public record RotationResult(User user, String newRefreshToken) {
    }
}
