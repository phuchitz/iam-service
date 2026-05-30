package com.enterprise.iam.controller;

import com.enterprise.iam.audit.AuditService;
import com.enterprise.iam.dto.request.AdminResetPasswordRequest;
import com.enterprise.iam.dto.request.AssignRoleRequest;
import com.enterprise.iam.dto.request.UpdateUserRequest;
import com.enterprise.iam.dto.response.AuditLogResponse;
import com.enterprise.iam.dto.response.PageResponse;
import com.enterprise.iam.dto.response.UserResponse;
import com.enterprise.iam.security.Permissions;
import com.enterprise.iam.service.AuditQueryService;
import com.enterprise.iam.service.UserManagementService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

import java.time.Instant;
import java.util.UUID;

@RestController
@RequestMapping("/api/v1/admin")
@RequiredArgsConstructor
@Tag(name = "Admin Management", description = "Admin-only user and role management APIs")
@SecurityRequirement(name = "bearerAuth")
public class AdminController {

    private final UserManagementService userManagementService;
    private final AuditQueryService auditQueryService;

    // ─── User Management ──────────────────────────────────────────────────────

    @GetMapping("/users")
    @PreAuthorize("hasAuthority('" + Permissions.USER_READ + "')")
    @Operation(summary = "List all users", description = "Paginated list of all registered users. Requires USER:READ permission.")
    public ResponseEntity<PageResponse<UserResponse>> listUsers(
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "20") int size,
            @RequestParam(defaultValue = "createdAt") String sortBy,
            @RequestParam(defaultValue = "DESC") String direction
    ) {
        Sort sort = Sort.by(Sort.Direction.fromString(direction), sortBy);
        return ResponseEntity.ok(userManagementService.listUsers(PageRequest.of(page, size, sort)));
    }

    @GetMapping("/users/{userId}")
    @PreAuthorize("hasAuthority('" + Permissions.USER_READ + "')")
    @Operation(summary = "Get user by ID")
    public ResponseEntity<UserResponse> getUserById(@PathVariable UUID userId) {
        return ResponseEntity.ok(userManagementService.getUserById(userId));
    }

    @PutMapping("/users/{userId}")
    @PreAuthorize("hasAuthority('" + Permissions.USER_WRITE + "')")
    @Operation(summary = "Update user profile", description = "Requires USER:WRITE permission.")
    public ResponseEntity<UserResponse> updateUser(
            @PathVariable UUID userId,
            @Valid @RequestBody UpdateUserRequest request,
            Authentication authentication,
            HttpServletRequest httpRequest
    ) {
        return ResponseEntity.ok(
                userManagementService.updateUser(userId, request, authentication, httpRequest)
        );
    }

    @PostMapping("/users/{userId}/disable")
    @PreAuthorize("hasAuthority('" + Permissions.USER_DISABLE + "')")
    @Operation(summary = "Disable user account", description = "Soft-disables a user. Requires USER:DISABLE permission.")
    public ResponseEntity<Void> disableUser(
            @PathVariable UUID userId,
            Authentication authentication,
            HttpServletRequest httpRequest
    ) {
        userManagementService.disableUser(userId, authentication, httpRequest);
        return ResponseEntity.noContent().build();
    }

    @PostMapping("/users/{userId}/enable")
    @PreAuthorize("hasAuthority('" + Permissions.USER_DISABLE + "')")
    @Operation(summary = "Enable user account")
    public ResponseEntity<Void> enableUser(
            @PathVariable UUID userId,
            Authentication authentication,
            HttpServletRequest httpRequest
    ) {
        userManagementService.enableUser(userId, authentication, httpRequest);
        return ResponseEntity.noContent().build();
    }

    @PostMapping("/users/reset-password")
    @PreAuthorize("hasAuthority('" + Permissions.ADMIN_RESET_PASSWORD + "')")
    @Operation(summary = "Admin-initiated password reset", description = "Requires ADMIN:RESET_PASSWORD permission.")
    public ResponseEntity<Void> resetPassword(
            @Valid @RequestBody AdminResetPasswordRequest request,
            Authentication authentication,
            HttpServletRequest httpRequest
    ) {
        userManagementService.resetPassword(request, authentication, httpRequest);
        return ResponseEntity.noContent().build();
    }

    // ─── Role Assignment ──────────────────────────────────────────────────────

    @PostMapping("/users/assign-role")
    @PreAuthorize("hasAuthority('" + Permissions.ROLE_ASSIGN + "')")
    @Operation(summary = "Assign role to user", description = "Requires ROLE:ASSIGN permission.")
    public ResponseEntity<UserResponse> assignRole(
            @Valid @RequestBody AssignRoleRequest request,
            Authentication authentication,
            HttpServletRequest httpRequest
    ) {
        return ResponseEntity.ok(
                userManagementService.assignRole(request.getUserId(), request.getRoleName(), authentication, httpRequest)
        );
    }

    @DeleteMapping("/users/{userId}/roles/{roleName}")
    @PreAuthorize("hasAuthority('" + Permissions.ROLE_REVOKE + "')")
    @Operation(summary = "Revoke role from user", description = "Requires ROLE:REVOKE permission.")
    public ResponseEntity<UserResponse> revokeRole(
            @PathVariable UUID userId,
            @PathVariable String roleName,
            Authentication authentication,
            HttpServletRequest httpRequest
    ) {
        return ResponseEntity.ok(
                userManagementService.revokeRole(userId, roleName, authentication, httpRequest)
        );
    }

    // ─── Audit Logs ───────────────────────────────────────────────────────────

    @GetMapping("/audit-logs")
    @PreAuthorize("hasAuthority('" + Permissions.AUDIT_VIEW + "')")
    @Operation(summary = "View all audit logs", description = "Requires AUDIT:VIEW permission.")
    public ResponseEntity<PageResponse<AuditLogResponse>> getAuditLogs(
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "50") int size
    ) {
        Sort sort = Sort.by(Sort.Direction.DESC, "createdAt");
        return ResponseEntity.ok(
                auditQueryService.getAllLogs(PageRequest.of(page, size, sort))
        );
    }

    @GetMapping("/audit-logs/user/{userId}")
    @PreAuthorize("hasAuthority('" + Permissions.AUDIT_VIEW + "')")
    @Operation(summary = "View audit logs for a specific user")
    public ResponseEntity<PageResponse<AuditLogResponse>> getAuditLogsByUser(
            @PathVariable UUID userId,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "50") int size
    ) {
        return ResponseEntity.ok(
                auditQueryService.getLogsByTargetUser(userId, PageRequest.of(page, size))
        );
    }

    @GetMapping("/audit-logs/range")
    @PreAuthorize("hasAuthority('" + Permissions.AUDIT_VIEW + "')")
    @Operation(summary = "View audit logs within a date range")
    public ResponseEntity<PageResponse<AuditLogResponse>> getAuditLogsByDateRange(
            @RequestParam Instant from,
            @RequestParam Instant to,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "50") int size
    ) {
        return ResponseEntity.ok(
                auditQueryService.getLogsByDateRange(from, to, PageRequest.of(page, size))
        );
    }
}