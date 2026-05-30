package com.enterprise.iam.security;

public final class Permissions {

    public static final String USER_READ = "user:read";
    public static final String USER_WRITE = "user:write";
    public static final String USER_DISABLE = "user:disable";
    public static final String ROLE_ASSIGN = "role:assign";
    public static final String ROLE_REVOKE = "role:revoke";
    public static final String ADMIN_RESET_PASSWORD = "admin:reset_password";
    public static final String AUDIT_VIEW = "audit:view";

    private Permissions() {
    }
}
