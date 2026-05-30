package com.enterprise.iam.service;

import com.enterprise.iam.audit.AuditService;
import com.enterprise.iam.dto.request.AdminResetPasswordRequest;
import com.enterprise.iam.dto.request.UpdateUserRequest;
import com.enterprise.iam.dto.response.PageResponse;
import com.enterprise.iam.dto.response.UserResponse;
import com.enterprise.iam.entity.Role;
import com.enterprise.iam.entity.User;
import com.enterprise.iam.exception.ResourceNotFoundException;
import com.enterprise.iam.exception.RoleNotFoundException;
import com.enterprise.iam.repository.RoleRepository;
import com.enterprise.iam.repository.UserRepository;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.security.core.Authentication;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.UUID;
import java.util.stream.Collectors;

@Slf4j
@Service
@RequiredArgsConstructor
public class UserManagementService {

    private final UserRepository userRepository;
    private final RoleRepository roleRepository;
    private final PasswordEncoder passwordEncoder;
    private final AuditService auditService;

    /**
     * Lists all users with pagination.
     * Admins need to browse the full user directory.
     */
    @Transactional(readOnly = true)
    public PageResponse<UserResponse> listUsers(Pageable pageable) {
        Page<User> page = userRepository.findAllWithRoles(pageable);
        return PageResponse.<UserResponse>builder()
                .content(page.getContent().stream().map(this::toResponse).toList())
                .page(page.getNumber())
                .size(page.getSize())
                .totalElements(page.getTotalElements())
                .totalPages(page.getTotalPages())
                .last(page.isLast())
                .build();
    }

    /**
     * Gets a single user's full profile including roles.
     */
    @Transactional(readOnly = true)
    public UserResponse getUserById(UUID userId) {
        User user = findUserById(userId);
        return toResponse(user);
    }

    /**
     * Admin can update user's basic profile details.
     * Password changes use the dedicated reset endpoint.
     */
    @Transactional
    public UserResponse updateUser(
            UUID userId,
            UpdateUserRequest request,
            Authentication actor,
            HttpServletRequest httpRequest
    ) {
        User user = findUserById(userId);

        boolean changed = false;

        if (request.getFirstName() != null) {
            user.setFirstName(request.getFirstName());
            changed = true;
        }
        if (request.getLastName() != null) {
            user.setLastName(request.getLastName());
            changed = true;
        }
        if (request.getEmail() != null && !request.getEmail().equals(user.getEmail())) {
            if (userRepository.existsByEmail(request.getEmail())) {
                throw new IllegalArgumentException("Email already in use");
            }
            user.setEmail(request.getEmail());
            changed = true;
        }

        if (changed) {
            userRepository.save(user);
            auditService.record(
                    actor.getName(),
                    AuditService.Actions.USER_UPDATED,
                    user.getId(),
                    user.getUsername(),
                    "Profile updated by admin",
                    httpRequest
            );
        }

        return toResponse(user);
    }

    /**
     * Disabling an account is preferred over deletion in enterprise IAM.
     * It preserves audit history and prevents username reuse attacks.
     */
    @Transactional
    public void disableUser(UUID userId, Authentication actor, HttpServletRequest httpRequest) {
        User user = findUserById(userId);
        preventSelfModification(actor, user, "disable");

        userRepository.updateEnabledStatus(userId, false);

        auditService.record(
                actor.getName(),
                AuditService.Actions.USER_DISABLED,
                user.getId(),
                user.getUsername(),
                "Account disabled by admin",
                httpRequest
        );

        log.info("User disabled: username={} by admin={}", user.getUsername(), actor.getName());
    }

    @Transactional
    public void enableUser(UUID userId, Authentication actor, HttpServletRequest httpRequest) {
        User user = findUserById(userId);

        userRepository.updateEnabledStatus(userId, true);

        auditService.record(
                actor.getName(),
                AuditService.Actions.USER_ENABLED,
                user.getId(),
                user.getUsername(),
                "Account enabled by admin",
                httpRequest
        );

        log.info("User enabled: username={} by admin={}", user.getUsername(), actor.getName());
    }

    /**
     * Admin-initiated password reset.
     *
     * In production, this typically sends a reset link via email.
     * For this implementation we accept a new password directly
     * (suitable for internal admin tooling).
     */
    @Transactional
    public void resetPassword(
            AdminResetPasswordRequest request,
            Authentication actor,
            HttpServletRequest httpRequest
    ) {
        User user = findUserById(request.getUserId());
        preventSelfModification(actor, user, "reset password for");

        user.setPasswordHash(passwordEncoder.encode(request.getNewPassword()));
        userRepository.save(user);

        auditService.record(
                actor.getName(),
                AuditService.Actions.PASSWORD_RESET,
                user.getId(),
                user.getUsername(),
                "Password reset by admin",
                httpRequest
        );

        log.info("Password reset: username={} by admin={}", user.getUsername(), actor.getName());
    }

    /**
     * Assigns a role to a user.
     *
     * RBAC principle: roles are assigned at the user level,
     * not embedded in tokens. This means changes take effect
     * on next token refresh — a deliberate security boundary.
     */
    @Transactional
    public UserResponse assignRole(
            UUID userId,
            String roleName,
            Authentication actor,
            HttpServletRequest httpRequest
    ) {
        User user = findUserById(userId);
        Role role = roleRepository.findByName(roleName)
                .orElseThrow(() -> new RoleNotFoundException(roleName));

        // Idempotent: assigning an existing role is a no-op
        if (user.getRoles().contains(role)) {
            return toResponse(user);
        }

        // Privilege escalation guard: non-superadmins cannot assign ROLE_ADMIN
        preventPrivilegeEscalation(actor, role);

        user.getRoles().add(role);
        userRepository.save(user);

        auditService.record(
                actor.getName(),
                AuditService.Actions.ROLE_ASSIGNED,
                user.getId(),
                user.getUsername(),
                "Role assigned: " + roleName,
                httpRequest
        );

        log.info("Role {} assigned to user {} by {}", roleName, user.getUsername(), actor.getName());
        return toResponse(user);
    }

    @Transactional
    public UserResponse revokeRole(
            UUID userId,
            String roleName,
            Authentication actor,
            HttpServletRequest httpRequest
    ) {
        User user = findUserById(userId);
        Role role = roleRepository.findByName(roleName)
                .orElseThrow(() -> new RoleNotFoundException(roleName));

        if (!user.getRoles().contains(role)) {
            return toResponse(user); // idempotent
        }

        user.getRoles().remove(role);
        userRepository.save(user);

        auditService.record(
                actor.getName(),
                AuditService.Actions.ROLE_REVOKED,
                user.getId(),
                user.getUsername(),
                "Role revoked: " + roleName,
                httpRequest
        );

        log.info("Role {} revoked from user {} by {}", roleName, user.getUsername(), actor.getName());
        return toResponse(user);
    }

    // ─── Private Helpers ──────────────────────────────────────────────────────

    private User findUserById(UUID userId) {
        return userRepository.findById(userId)
                .orElseThrow(() -> new ResourceNotFoundException("User", "id", userId.toString()));
    }

    /**
     * Prevents admins from disabling or modifying their own account.
     * This protects against accidental lockout and ensures admin
     * changes are always reviewed by another admin.
     */
    private void preventSelfModification(Authentication actor, User target, String action) {
        if (actor.getName().equals(target.getUsername())) {
            throw new IllegalArgumentException("Admins cannot " + action + " their own account");
        }
    }

    /**
     * Privilege escalation prevention: only superadmins (or system)
     * should be able to grant ROLE_ADMIN to other users.
     *
     * In production, this would check against a hierarchy or
     * dedicated permission like ROLE:ESCALATE.
     */
    private void preventPrivilegeEscalation(Authentication actor, Role targetRole) {
        boolean actorIsAdmin = actor.getAuthorities().stream()
                .anyMatch(a -> a.getAuthority().equals("ROLE_ADMIN"));

        if ("ROLE_ADMIN".equals(targetRole.getName()) && !actorIsAdmin) {
            throw new IllegalArgumentException("Insufficient privileges to assign ROLE_ADMIN");
        }
    }

    private UserResponse toResponse(User user) {
        return UserResponse.builder()
                .id(user.getId())
                .username(user.getUsername())
                .email(user.getEmail())
                .firstName(user.getFirstName())
                .lastName(user.getLastName())
                .enabled(user.isEnabled())
                .roles(user.getRoles().stream().map(Role::getName).collect(Collectors.toSet()))
                .permissions(
                        user.getRoles().stream()
                                .flatMap(role -> role.getPermissions().stream())
                                .map(p -> p.getName())
                                .collect(Collectors.toSet())
                )
                .createdAt(user.getCreatedAt())
                .updatedAt(user.getUpdatedAt())
                .build();
    }
}
