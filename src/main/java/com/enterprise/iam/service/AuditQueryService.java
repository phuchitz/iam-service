package com.enterprise.iam.service;

import com.enterprise.iam.dto.response.AuditLogResponse;
import com.enterprise.iam.dto.response.PageResponse;
import com.enterprise.iam.entity.AuditLog;
import com.enterprise.iam.repository.AuditLogRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.UUID;

@Service
@RequiredArgsConstructor
public class AuditQueryService {

    private final AuditLogRepository auditLogRepository;

    @Transactional(readOnly = true)
    public PageResponse<AuditLogResponse> getAllLogs(Pageable pageable) {
        return toPageResponse(auditLogRepository.findAll(pageable));
    }

    @Transactional(readOnly = true)
    public PageResponse<AuditLogResponse> getLogsByTargetUser(UUID userId, Pageable pageable) {
        return toPageResponse(auditLogRepository.findByTargetUserId(userId, pageable));
    }

    @Transactional(readOnly = true)
    public PageResponse<AuditLogResponse> getLogsByDateRange(Instant from, Instant to, Pageable pageable) {
        return toPageResponse(auditLogRepository.findByCreatedAtBetween(from, to, pageable));
    }

    private PageResponse<AuditLogResponse> toPageResponse(Page<AuditLog> page) {
        return PageResponse.<AuditLogResponse>builder()
                .content(page.getContent().stream().map(this::toResponse).toList())
                .page(page.getNumber())
                .size(page.getSize())
                .totalElements(page.getTotalElements())
                .totalPages(page.getTotalPages())
                .last(page.isLast())
                .build();
    }

    private AuditLogResponse toResponse(AuditLog auditLog) {
        return AuditLogResponse.builder()
                .id(auditLog.getId())
                .eventType(auditLog.getEventType())
                .actorUsername(auditLog.getActorUsername())
                .targetUsername(auditLog.getTargetUsername())
                .ipAddress(auditLog.getIpAddress() == null ? null : auditLog.getIpAddress().getHostAddress())
                .userAgent(auditLog.getUserAgent())
                .resource(auditLog.getResource())
                .httpMethod(auditLog.getHttpMethod())
                .outcome(auditLog.getOutcome())
                .failureReason(auditLog.getFailureReason())
                .metadata(auditLog.getMetadata())
                .createdAt(auditLog.getCreatedAt())
                .build();
    }
}
