package com.enterprise.iam.audit;

/**
 * Enumeration of all auditable security events in the IAM system.
 *
 * Naming convention: NOUN_VERB (past-tense action on a domain object).
 * Grouping by prefix makes log filtering straightforward in SIEM tools.
 *
 * New event types must be added here to maintain exhaustive coverage.
 * SOC 2 Type II and ISO 27001 both require logging of all the event
 * categories below.
 */
public enum AuditEventType {

    // -------------------------------------------------------------------------
    // Authentication events
    // -------------------------------------------------------------------------
    LOGIN_SUCCESS,
    LOGIN_FAILURE,
    LOGIN_BLOCKED,          // account locked at login attempt time
    LOGOUT,
    TOKEN_REFRESHED,
    TOKEN_REVOKED,
    TOKEN_EXPIRED,

    // -------------------------------------------------------------------------
    // Account lifecycle events
    // -------------------------------------------------------------------------
    USER_REGISTERED,
    USER_ENABLED,
    USER_DISABLED,
    USER_LOCKED,
    USER_UNLOCKED,
    USER_DELETED,
    USER_UPDATED,

    // -------------------------------------------------------------------------
    // Credential events
    // -------------------------------------------------------------------------
    PASSWORD_CHANGED,
    PASSWORD_RESET_REQUESTED,
    PASSWORD_RESET_COMPLETED,
    EMAIL_VERIFIED,

    // -------------------------------------------------------------------------
    // Authorization / RBAC events
    // -------------------------------------------------------------------------
    ROLE_ASSIGNED,
    ROLE_REVOKED,
    ROLE_CREATED,
    ROLE_DELETED,
    PERMISSION_GRANTED,
    PERMISSION_REVOKED,

    // -------------------------------------------------------------------------
    // Access control events
    // -------------------------------------------------------------------------
    ACCESS_DENIED,
    UNAUTHORIZED_ACCESS_ATTEMPT,

    // -------------------------------------------------------------------------
    // System / administrative events
    // -------------------------------------------------------------------------
    SYSTEM_BOOTSTRAP,
    ADMIN_ACTION,
    TOKEN_CLEANUP_JOB        // scheduled job that purges expired tokens
}