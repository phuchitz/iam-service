package com.enterprise.iam.entity;

import jakarta.persistence.*;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import lombok.*;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

import java.net.InetAddress;
import java.time.Instant;
import java.util.UUID;

/**
 * Persistent refresh token entity.
 *
 * Why store refresh tokens server-side when JWTs are stateless?
 * Access tokens ARE stateless — short-lived (15 min), verified via signature only.
 * Refresh tokens MUST be revocable:
 *   - User logs out → token revoked immediately
 *   - Security incident → all tokens for a user can be invalidated
 *   - Stolen token detected → revoke specific token without affecting other sessions
 *
 * We store a SHA-256 HASH of the raw token, not the token itself.
 * This prevents the token store from becoming a primary attack target —
 * a database breach exposes hashes, not usable tokens.
 *
 * The token family / rotation pattern (not implemented here for brevity) is
 * recommended for high-security environments to detect refresh token theft.
 */
@Entity
@Table(
        name = "refresh_tokens",
        indexes = {
                @Index(name = "idx_refresh_tokens_user_id",    columnList = "user_id"),
                @Index(name = "idx_refresh_tokens_token_hash", columnList = "token_hash", unique = true),
                @Index(name = "idx_refresh_tokens_expires_at", columnList = "expires_at")
        }
)
@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
@Builder
@EqualsAndHashCode(of = "id", callSuper = false)
@ToString(exclude = {"tokenHash", "user"})
public class RefreshToken {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    @Column(updatable = false, nullable = false)
    private UUID id;

    @NotNull
    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "user_id", nullable = false)
    private User user;

    /**
     * SHA-256 hash of the raw refresh token string.
     * Raw token is returned to the client on login/refresh and never stored.
     */
    @NotBlank
    @Column(name = "token_hash", nullable = false, unique = true, length = 255)
    private String tokenHash;

    @Transient
    private String tokenValue;

    @Column(name = "device_info", length = 255)
    private String deviceInfo;  // parsed from User-Agent header

    @Column(name = "ip_address", columnDefinition = "inet")
    @JdbcTypeCode(SqlTypes.INET)
    private InetAddress ipAddress;

    @Column(name = "issued_at", nullable = false, updatable = false)
    @Builder.Default
    private Instant issuedAt = Instant.now();

    @NotNull
    @Column(name = "expires_at", nullable = false)
    private Instant expiresAt;

    @Column(name = "revoked_at")
    private Instant revokedAt;

    @Column(name = "revoke_reason", length = 100)
    private String revokeReason;

    // -------------------------------------------------------------------------
    // Domain logic
    // -------------------------------------------------------------------------

    public boolean isExpired() {
        return Instant.now().isAfter(this.expiresAt);
    }

    public boolean isRevoked() {
        return this.revokedAt != null;
    }

    public boolean isActive() {
        return !isExpired() && !isRevoked();
    }

    public void revoke(String reason) {
        this.revokedAt = Instant.now();
        this.revokeReason = reason;
    }
}
