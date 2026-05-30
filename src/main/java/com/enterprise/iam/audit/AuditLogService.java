package com.enterprise.iam.audit;

import com.enterprise.iam.entity.AuditLog;
import com.enterprise.iam.entity.User;
import com.enterprise.iam.repository.AuditLogRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.Map;


@Slf4j
@Service
@RequiredArgsConstructor
public class AuditLogService {

    private final AuditLogRepository auditLogRepository;

    /**
     * Records a successful authentication event.
     */
    @Async
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void logLoginSuccess(User user, String ipAddress, String userAgent) {
        persist(AuditLog.builder()
                .eventType(AuditEventType.LOGIN_SUCCESS)
                .user(user)
                .actorUsername(user.getUsername())
                .ipAddress(parseIp(ipAddress))
                .userAgent(truncate(userAgent, 500))
                .outcome(AuditOutcome.SUCCESS)
                .build());
    }

    /**
     * Records a failed login attempt — critical for brute-force detection.
     */
    @Async
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void logLoginFailure(String attemptedUsername, String ipAddress, String userAgent, String reason) {
        persist(AuditLog.builder()
                .eventType(AuditEventType.LOGIN_FAILURE)
                .actorUsername(attemptedUsername)
                .ipAddress(parseIp(ipAddress))
                .userAgent(truncate(userAgent, 500))
                .outcome(AuditOutcome.FAILURE)
                .failureReason(reason)
                .build());
    }

    /**
     * Records a blocked login (account locked).
     */
    @Async
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void logLoginBlocked(String username, String ipAddress) {
        persist(AuditLog.builder()
                .eventType(AuditEventType.LOGIN_BLOCKED)
                .actorUsername(username)
                .ipAddress(parseIp(ipAddress))
                .outcome(AuditOutcome.BLOCKED)
                .failureReason("Account locked due to excessive failed login attempts")
                .build());
    }

    @Async
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void logSecurityEvent(String eventType, String targetUserId, String reason) {
        persist(AuditLog.builder()
                .eventType(resolveEventType(eventType))
                .targetUserId(parseUuid(targetUserId))
                .actorUsername("SYSTEM")
                .outcome(AuditOutcome.FAILURE)
                .failureReason(truncate(reason, 255))
                .build());
    }

    @Async
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void logEvent(String eventType, String actorUsername, String targetUserId, String details) {
        persist(AuditLog.builder()
                .eventType(resolveEventType(eventType))
                .actorUsername(actorUsername)
                .targetUserId(parseUuid(targetUserId))
                .outcome(AuditOutcome.SUCCESS)
                .metadata(details == null ? null : Map.of("details", details))
                .build());
    }

    /**
     * Generic event logger for RBAC and administrative operations.
     */
    @Async
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void logEvent(AuditEventType eventType,
                         User actor,
                         String targetUsername,
                         AuditOutcome outcome,
                         String resource,
                         String httpMethod,
                         Map<String, Object> metadata) {
        persist(AuditLog.builder()
                .eventType(eventType)
                .user(actor)
                .actorUsername(actor != null ? actor.getUsername() : "SYSTEM")
                .targetUsername(targetUsername)
                .outcome(outcome)
                .resource(resource)
                .httpMethod(httpMethod)
                .metadata(metadata)
                .build());
    }

    @Async
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void logLogout(User user, String ipAddress) {
        persist(AuditLog.builder()
                .eventType(AuditEventType.LOGOUT)
                .user(user)
                .actorUsername(user.getUsername())
                .ipAddress(parseIp(ipAddress))
                .outcome(AuditOutcome.SUCCESS)
                .build());
    }

    // -------------------------------------------------------------------------
    // Private helpers
    // -------------------------------------------------------------------------

    private void persist(AuditLog entry) {
        try {
            auditLogRepository.save(entry);
        } catch (Exception ex) {
            // Never let audit failure impact the caller
            log.error("Failed to persist audit log entry [eventType={}]: {}",
                    entry.getEventType(), ex.getMessage(), ex);
        }
    }

    private InetAddress parseIp(String ip) {
        if (ip == null || ip.isBlank()) return null;
        try {
            return InetAddress.getByName(ip.trim());
        } catch (UnknownHostException e) {
            log.warn("Could not parse IP address for audit log: {}", ip);
            return null;
        }
    }

    private String truncate(String value, int maxLength) {
        if (value == null) return null;
        return value.length() > maxLength ? value.substring(0, maxLength) : value;
    }

    private AuditEventType resolveEventType(String value) {
        try {
            return AuditEventType.valueOf(value);
        } catch (IllegalArgumentException ex) {
            return AuditEventType.ADMIN_ACTION;
        }
    }

    private java.util.UUID parseUuid(String value) {
        if (value == null || value.isBlank()) {
            return null;
        }
        try {
            return java.util.UUID.fromString(value);
        } catch (IllegalArgumentException ex) {
            return null;
        }
    }
}
