package com.enterprise.iam.dto.response;

import com.enterprise.iam.audit.AuditEventType;
import com.enterprise.iam.audit.AuditOutcome;
import lombok.Builder;
import lombok.Getter;

import java.time.Instant;
import java.util.Map;
import java.util.UUID;

@Getter
@Builder
public class AuditLogResponse {

    private UUID id;
    private AuditEventType eventType;
    private String actorUsername;
    private String targetUsername;
    private String ipAddress;
    private String userAgent;
    private String resource;
    private String httpMethod;
    private AuditOutcome outcome;
    private String failureReason;
    private Map<String, Object> metadata;
    private Instant createdAt;
}
