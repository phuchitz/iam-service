-- =============================================================================
-- IAM Service — Database Initialisation Script
--
-- Runs once on first PostgreSQL container start (via docker-entrypoint-initdb.d).
-- In production, schema migrations are managed by Flyway/Liquibase — this file
-- is for local development bootstrap only.
-- =============================================================================

-- Enable UUID generation extension
CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- Performance: ensure pg_trgm is available for future LIKE index optimisations
CREATE EXTENSION IF NOT EXISTS "pg_trgm";

-- =============================================================================
-- ROLES TABLE
-- Stores application roles (ROLE_USER, ROLE_ADMIN, etc.)
-- =============================================================================
CREATE TABLE IF NOT EXISTS roles (
    id          BIGSERIAL PRIMARY KEY,
    name        VARCHAR(50)  NOT NULL UNIQUE,
    description VARCHAR(255),
    created_at  TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at  TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

-- =============================================================================
-- USERS TABLE
-- Core identity record. Password is always stored as BCrypt hash ($2a$).
-- =============================================================================
CREATE TABLE IF NOT EXISTS users (
    id               BIGSERIAL    PRIMARY KEY,
    username         VARCHAR(50)  NOT NULL UNIQUE,
    email            VARCHAR(255) NOT NULL UNIQUE,
    password_hash    VARCHAR(255) NOT NULL,
    first_name       VARCHAR(100),
    last_name        VARCHAR(100),
    phone_number     VARCHAR(20),
    enabled          BOOLEAN      NOT NULL DEFAULT TRUE,
    account_locked   BOOLEAN      NOT NULL DEFAULT FALSE,
    -- Tracks failed login attempts for account lockout policy
    failed_login_attempts  INT    NOT NULL DEFAULT 0,
    last_login_at    TIMESTAMPTZ,
    password_changed_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_at       TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at       TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    created_by       VARCHAR(100),
    updated_by       VARCHAR(100)
);

-- =============================================================================
-- USER_ROLES JOIN TABLE
-- Many-to-many: a user can have multiple roles, a role can belong to many users.
-- =============================================================================
CREATE TABLE IF NOT EXISTS user_roles (
    user_id    BIGINT NOT NULL REFERENCES users(id)  ON DELETE CASCADE,
    role_id    BIGINT NOT NULL REFERENCES roles(id)  ON DELETE CASCADE,
    assigned_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    assigned_by VARCHAR(100),
    PRIMARY KEY (user_id, role_id)
);

-- =============================================================================
-- REFRESH_TOKENS TABLE
-- Stores opaque refresh tokens for JWT rotation.
-- One active token per user; old tokens are revoked on rotation.
-- =============================================================================
CREATE TABLE IF NOT EXISTS refresh_tokens (
    id           BIGSERIAL    PRIMARY KEY,
    user_id      BIGINT       NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    -- Stored as SHA-256 hash of the raw token value for security
    token_hash   VARCHAR(255) NOT NULL UNIQUE,
    expires_at   TIMESTAMPTZ  NOT NULL,
    revoked      BOOLEAN      NOT NULL DEFAULT FALSE,
    revoked_at   TIMESTAMPTZ,
    revoked_reason VARCHAR(100),  -- e.g. 'LOGOUT', 'ROTATION', 'ADMIN_REVOKE'
    issued_at    TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    client_ip    VARCHAR(45),     -- IPv6-compatible width
    user_agent   VARCHAR(500)
);

-- =============================================================================
-- AUDIT_LOGS TABLE
-- Immutable append-only log of security-relevant events.
-- Never DELETE from this table — archive to cold storage if needed.
-- =============================================================================
CREATE TABLE IF NOT EXISTS audit_logs (
    id            BIGSERIAL    PRIMARY KEY,
    event_type    VARCHAR(100) NOT NULL,  -- e.g. USER_LOGIN, TOKEN_REFRESH, PASSWORD_CHANGE
    user_id       BIGINT       REFERENCES users(id) ON DELETE SET NULL,
    username      VARCHAR(50),            -- Denormalised for query performance
    ip_address    VARCHAR(45),
    user_agent    VARCHAR(500),
    request_id    VARCHAR(36),            -- UUID from MDC for request correlation
    outcome       VARCHAR(20)  NOT NULL,  -- SUCCESS | FAILURE
    detail        TEXT,                   -- JSON blob for additional context
    created_at    TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

-- =============================================================================
-- INDEXES
-- =============================================================================

-- Users — frequent lookups by email and username
CREATE INDEX IF NOT EXISTS idx_users_email    ON users(email);
CREATE INDEX IF NOT EXISTS idx_users_username ON users(username);
CREATE INDEX IF NOT EXISTS idx_users_enabled  ON users(enabled) WHERE enabled = FALSE;

-- Refresh tokens — primary lookup path during token validation
CREATE INDEX IF NOT EXISTS idx_refresh_tokens_user_id    ON refresh_tokens(user_id);
CREATE INDEX IF NOT EXISTS idx_refresh_tokens_expires_at ON refresh_tokens(expires_at);
CREATE INDEX IF NOT EXISTS idx_refresh_tokens_revoked    ON refresh_tokens(revoked) WHERE revoked = FALSE;

-- Audit logs — time-range queries and per-user history
CREATE INDEX IF NOT EXISTS idx_audit_logs_user_id    ON audit_logs(user_id);
CREATE INDEX IF NOT EXISTS idx_audit_logs_created_at ON audit_logs(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_event_type ON audit_logs(event_type);
CREATE INDEX IF NOT EXISTS idx_audit_logs_request_id ON audit_logs(request_id);

-- =============================================================================
-- SEED DATA
-- Default roles and an initial admin user.
-- Admin password: Admin@1234 (BCrypt $2a$12$ hash — CHANGE IN PRODUCTION)
-- =============================================================================

INSERT INTO roles (name, description) VALUES
    ('ROLE_USER',  'Standard authenticated user — read-only access to own profile'),
    ('ROLE_ADMIN', 'Administrator — full access to user management and audit logs')
ON CONFLICT (name) DO NOTHING;

INSERT INTO users (username, email, password_hash, first_name, last_name, enabled, created_by)
VALUES (
    'system.admin',
    'admin@enterprise.local',
    '$2a$12$92IXUNpkjO0rOQ5byMi.Ye4oKoEa3Ro9llC/.og/at2.uheWG/igi',  -- Admin@1234
    'System',
    'Administrator',
    TRUE,
    'SYSTEM_INIT'
) ON CONFLICT (username) DO NOTHING;

-- Assign ADMIN role to the seed admin user
INSERT INTO user_roles (user_id, role_id, assigned_by)
SELECT u.id, r.id, 'SYSTEM_INIT'
FROM   users u, roles r
WHERE  u.username = 'system.admin'
AND    r.name     = 'ROLE_ADMIN'
ON CONFLICT DO NOTHING;

-- Also assign USER role so admin can access all user-level endpoints
INSERT INTO user_roles (user_id, role_id, assigned_by)
SELECT u.id, r.id, 'SYSTEM_INIT'
FROM   users u, roles r
WHERE  u.username = 'system.admin'
AND    r.name     = 'ROLE_USER'
ON CONFLICT DO NOTHING;
