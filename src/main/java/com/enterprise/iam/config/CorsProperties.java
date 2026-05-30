package com.enterprise.iam.config;

import lombok.Getter;
import lombok.Setter;
import org.springframework.boot.context.properties.ConfigurationProperties;

import java.util.List;

/**
 * Strongly-typed binding for {@code application.security.cors.*} properties.
 *
 * <p>Separating CORS config into its own class (rather than hardcoding in
 * {@code WebSecurityConfig}) makes it trivial to adjust allowed origins per
 * environment via environment variables without touching Java code.
 */
@Getter
@Setter
@ConfigurationProperties(prefix = "application.security.cors")
public class CorsProperties {

    private List<String> allowedOrigins;
    private String allowedMethods;
    private String allowedHeaders;
    private String exposedHeaders;
    private long maxAge;
}
