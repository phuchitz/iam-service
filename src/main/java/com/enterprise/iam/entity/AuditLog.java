package com.enterprise.iam.entity;

import com.enterprise.iam.audit.AuditEventType;
import com.enterprise.iam.audit.AuditOutcome;
import jakarta.persistence.*;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import lombok.*;
import org.hibernate.annotations.Immutable;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

import java.net.InetAddress;
import java.time.Instant;
import java.util.Map;
import java.util.UUID;


@Entity
@Table(
        name = "audit_logs",
        indexes = {
                @Index(name = "idx_audit_logs_user_id",    columnList = "user_id"),
                @Index(name = "idx_audit_logs_event_type", columnList = "event_type"),
                @Index(name = "idx_audit_logs_created_at", columnList = "created_at"),
                @Index(name = "idx_audit_logs_outcome",    columnList = "outcome"),
                @Index(name = "idx_audit_logs_actor",      columnList = "actor_username")
        }
)
@Immutable  // Hibernate will never issue UPDATE for audit log rows
@Getter
@NoArgsConstructor
@AllArgsConstructor
@Builder
@EqualsAndHashCode(of = "id")
@ToString
public class AuditLog {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    @Column(updatable = false, nullable = false)
    private UUID id;

    @NotNull
    @Enumerated(EnumType.STRING)
    @Column(name = "event_type", nullable = false, length = 80)
    private AuditEventType eventType;

    // Nullable — system events (bootstrap, scheduler) have no associated user
    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "user_id")
    private User user;

    @Column(name = "target_user_id")
    private UUID targetUserId;

    @Size(max = 100)
    @Column(name = "actor_username", length = 100)
    private String actorUsername;   // who triggered the event

    @Size(max = 100)
    @Column(name = "target_username", length = 100)
    private String targetUsername;  // affected user (admin actions)

    @Column(name = "ip_address", columnDefinition = "inet")
    @JdbcTypeCode(SqlTypes.INET)
    private InetAddress ipAddress;

    @Size(max = 500)
    @Column(name = "user_agent", length = 500)
    private String userAgent;

    @Size(max = 200)
    @Column(length = 200)
    private String resource;    // e.g. /api/v1/admin/users/123

    @Size(max = 10)
    @Column(name = "http_method", length = 10)
    private String httpMethod;  // GET, POST, PUT, DELETE

    @NotNull
    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 20)
    private AuditOutcome outcome;   // SUCCESS | FAILURE | BLOCKED

    @Size(max = 255)
    @Column(name = "failure_reason", length = 255)
    private String failureReason;

    /**
     * JSONB column for flexible per-event metadata.
     * Uses hypersistence-utils JsonBinaryType for proper PostgreSQL JSONB mapping.
     * Examples:
     *   LOGIN_FAILURE   → { "attempted_username": "john.doe" }
     *   ROLE_ASSIGNED   → { "role": "ROLE_ADMIN", "assigned_by": "admin" }
     *   PASSWORD_CHANGE → { "ip": "10.0.0.1", "reason": "user_request" }
     */
    @JdbcTypeCode(SqlTypes.JSON)
    @Column(columnDefinition = "jsonb")
    private Map<String, Object> metadata;

    @Column(name = "created_at", nullable = false, updatable = false)
    @Builder.Default
    private Instant createdAt = Instant.now();
}
