package com.enterprise.iam.config;

import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import lombok.Getter;
import lombok.Setter;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

/**
 * Strongly-typed binding for {@code application.security.jwt.*} properties.
 *
 * <p>Why use {@code @ConfigurationProperties} instead of {@code @Value}?
 * <ul>
 *   <li>Centralises all JWT-related config in one validated class.</li>
 *   <li>Bean Validation annotations fail fast at startup if values are invalid —
 *       prevents the service from running with a missing or too-short secret.</li>
 *   <li>IDE auto-completion via the generated metadata JAR.</li>
 * </ul>
 */
@Getter
@Setter
@Validated
@ConfigurationProperties(prefix = "application.security.jwt")
public class JwtProperties {

    /**
     * HMAC-SHA512 signing secret.
     * Must be at least 64 characters (512 bits) for HS512 algorithm security.
     */
    @NotBlank(message = "JWT secret must not be blank")
    @Size(min = 64, message = "JWT secret must be at least 64 characters (512 bits) for HS512")
    private String secret;

    /**
     * Access token expiry in milliseconds. Default: 15 minutes.
     * Short lifetime limits the window of opportunity if a token is stolen.
     */
    @Min(value = 60_000, message = "Access token expiration must be at least 60 seconds")
    private long accessTokenExpiration;

    /**
     * Refresh token expiry in milliseconds. Default: 7 days.
     * Stored server-side so it can be revoked independently of the secret.
     */
    @Min(value = 300_000, message = "Refresh token expiration must be at least 5 minutes")
    private long refreshTokenExpiration;
}
