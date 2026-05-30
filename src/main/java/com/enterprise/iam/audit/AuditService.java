package com.enterprise.iam.audit;

import com.enterprise.iam.entity.AuditLog;
import com.enterprise.iam.repository.AuditLogRepository;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.UUID;

/**
 * Centralised audit service for recording all security-sensitive operations.
 *
 * Uses @Async to avoid blocking the main request thread —
 * audit writes should never impact API response latency.
 *
 * In enterprise systems, audit logs feed into SIEM (Security Information
 * and Event Management) platforms like Splunk, IBM QRadar, or Elastic SIEM.
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class AuditService {

    private final AuditLogRepository auditLogRepository;

    /**
     * Predefined action constants for consistency across the codebase.
     */
    public static final class Actions {
        public static final String USER_CREATED       = "USER_CREATED";
        public static final String USER_UPDATED       = "USER_UPDATED";
        public static final String USER_DISABLED      = "USER_DISABLED";
        public static final String USER_ENABLED       = "USER_ENABLED";
        public static final String PASSWORD_RESET     = "PASSWORD_RESET";
        public static final String ROLE_ASSIGNED      = "ROLE_ASSIGNED";
        public static final String ROLE_REVOKED       = "ROLE_REVOKED";
        public static final String ROLE_CREATED       = "ROLE_CREATED";
        public static final String LOGIN_SUCCESS      = "LOGIN_SUCCESS";
        public static final String LOGIN_FAILED       = "LOGIN_FAILED";
        public static final String LOGOUT             = "LOGOUT";
        public static final String TOKEN_REFRESHED    = "TOKEN_REFRESHED";
        public static final String PERMISSION_CHANGED = "PERMISSION_CHANGED";
    }

    /**
     * Records an audit event asynchronously.
     *
     * @param actorUsername   The user performing the action
     * @param action          The action being performed (use Actions constants)
     * @param targetUserId    The affected user's ID (nullable for non-user actions)
     * @param targetUsername  The affected user's username (nullable)
     * @param details         Human-readable detail string
     * @param request         HTTP request for IP/UserAgent extraction
     */
    @Async
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void record(
            String actorUsername,
            String action,
            UUID targetUserId,
            String targetUsername,
            String details,
            HttpServletRequest request
    ) {
        try {
            AuditLog auditLog = AuditLog.builder()
                    .actorUsername(actorUsername)
                    .eventType(toEventType(action))
                    .targetUserId(targetUserId)
                    .targetUsername(targetUsername)
                    .resource(request == null ? null : request.getRequestURI())
                    .httpMethod(request == null ? null : request.getMethod())
                    .outcome(AuditOutcome.SUCCESS)
                    .metadata(details == null ? null : java.util.Map.of("details", details))
                    .ipAddress(parseIp(extractIpAddress(request)))
                    .userAgent(extractUserAgent(request))
                    .build();

            auditLogRepository.save(auditLog);
            log.debug("Audit recorded: actor={} action={} target={}", actorUsername, action, targetUsername);
        } catch (Exception e) {
            // Audit failures must NEVER break the main business flow.
            // Log the failure for investigation but do not rethrow.
            log.error("Failed to record audit log: actor={} action={} error={}",
                    actorUsername, action, e.getMessage());
        }
    }

    /**
     * Overload for system-level events with no HTTP context.
     */
    @Async
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void record(String actorUsername, String action, String details) {
        try {
            AuditLog auditLog = AuditLog.builder()
                    .actorUsername(actorUsername)
                    .eventType(toEventType(action))
                    .outcome(AuditOutcome.SUCCESS)
                    .metadata(details == null ? null : java.util.Map.of("details", details))
                    .build();

            auditLogRepository.save(auditLog);
        } catch (Exception e) {
            log.error("Failed to record system audit: action={} error={}", action, e.getMessage());
        }
    }

    private String extractIpAddress(HttpServletRequest request) {
        if (request == null) return null;
        // X-Forwarded-For header is set by load balancers/proxies.
        // Always check it before falling back to remote address.
        String xForwardedFor = request.getHeader("X-Forwarded-For");
        if (xForwardedFor != null && !xForwardedFor.isBlank()) {
            return xForwardedFor.split(",")[0].trim();
        }
        return request.getRemoteAddr();
    }

    private String extractUserAgent(HttpServletRequest request) {
        if (request == null) return null;
        String ua = request.getHeader("User-Agent");
        // Truncate to avoid excessively long values
        return ua != null && ua.length() > 512 ? ua.substring(0, 512) : ua;
    }

    private AuditEventType toEventType(String action) {
        try {
            return AuditEventType.valueOf(action);
        } catch (IllegalArgumentException ex) {
            return AuditEventType.ADMIN_ACTION;
        }
    }

    private InetAddress parseIp(String ip) {
        if (ip == null || ip.isBlank()) {
            return null;
        }
        try {
            return InetAddress.getByName(ip);
        } catch (UnknownHostException ex) {
            return null;
        }
    }
}
