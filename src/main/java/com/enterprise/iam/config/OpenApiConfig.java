package com.enterprise.iam.config;

import io.swagger.v3.oas.annotations.OpenAPIDefinition;
import io.swagger.v3.oas.annotations.enums.SecuritySchemeIn;
import io.swagger.v3.oas.annotations.enums.SecuritySchemeType;
import io.swagger.v3.oas.annotations.info.Contact;
import io.swagger.v3.oas.annotations.info.Info;
import io.swagger.v3.oas.annotations.info.License;
import io.swagger.v3.oas.annotations.security.SecurityScheme;
import io.swagger.v3.oas.annotations.servers.Server;
import org.springframework.context.annotation.Configuration;

/**
 * OpenAPI 3.0 metadata configuration.
 *
 * <p>Declares the JWT Bearer security scheme at the global level so that
 * Swagger UI's "Authorize" button works across all protected endpoints.
 * Individual endpoints reference this scheme via {@code @SecurityRequirement}.
 *
 * <p>The {@code @OpenAPIDefinition} annotation is processed by springdoc-openapi
 * at startup to enrich the generated {@code /v3/api-docs} JSON spec.
 */
@Configuration
@OpenAPIDefinition(
    info = @Info(
        title       = "Enterprise IAM Authentication Service",
        version     = "1.0.0",
        description = """
                Production-grade Identity and Access Management API providing:
                - JWT-based stateless authentication
                - Refresh token rotation with revocation
                - Role-Based Access Control (RBAC)
                - Full audit trail for compliance requirements
                """,
        contact = @Contact(
            name  = "Platform Security Team",
            email = "platform-security@enterprise.com",
            url   = "https://github.com/enterprise/iam-service"
        ),
        license = @License(
            name = "MIT",
            url  = "https://opensource.org/licenses/MIT"
        )
    ),
    servers = {
        @Server(url = "/",            description = "Current environment"),
        @Server(url = "http://localhost:8080", description = "Local development")
    }
)
@SecurityScheme(
    name        = "bearerAuth",
    type        = SecuritySchemeType.HTTP,
    scheme      = "bearer",
    bearerFormat = "JWT",
    in          = SecuritySchemeIn.HEADER,
    description = "Provide a valid JWT access token obtained from POST /api/v1/auth/login"
)
public class OpenApiConfig {
    // Configuration is driven entirely by the annotations above.
    // No bean definitions needed — springdoc reads the annotations via classpath scanning.
}
