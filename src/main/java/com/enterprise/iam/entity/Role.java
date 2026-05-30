package com.enterprise.iam.entity;

import jakarta.persistence.*;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import lombok.*;

import java.util.HashSet;
import java.util.Set;
import java.util.UUID;

/**
 * Represents an application role in the RBAC hierarchy.
 *
 * Design decisions:
 * - Roles are named with a "ROLE_" prefix per Spring Security convention so
 *   they integrate seamlessly with hasRole() expressions.
 * - isSystem=true marks built-in roles (ROLE_ADMIN, ROLE_USER) that the API
 *   must refuse to delete, preventing privilege-escalation through role removal.
 * - Roles own the role_permissions join table (EAGER fetch intentional for
 *   small permission sets; switch to LAZY + DTO projection if permission count
 *   grows significantly).
 */
@Entity
@Table(
        name = "roles",
        indexes = {
                @Index(name = "idx_roles_name", columnList = "name", unique = true)
        }
)
@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
@Builder
@EqualsAndHashCode(of = "id", callSuper = false)
@ToString(exclude = {"users", "permissions"})
public class Role extends BaseEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    @Column(updatable = false, nullable = false)
    private UUID id;

    @NotBlank
    @Size(max = 50)
    @Pattern(regexp = "^ROLE_[A-Z_]+$", message = "Role name must start with ROLE_ followed by uppercase letters")
    @Column(nullable = false, unique = true, length = 50)
    private String name;  // e.g. "ROLE_ADMIN"

    @Size(max = 255)
    @Column(length = 255)
    private String description;

    /**
     * Prevents built-in system roles from being deleted through the API.
     * Checked in RoleService before any delete operation.
     */
    @Column(name = "is_system", nullable = false)
    @Builder.Default
    private boolean isSystem = false;

    /**
     * Role owns the role_permissions join table.
     * CascadeType.PERSIST/MERGE allows saving a Role with its permissions in one call.
     * EAGER fetch is acceptable here because permission sets are small (< 50 rows).
     */
    @ManyToMany(fetch = FetchType.EAGER, cascade = {CascadeType.PERSIST, CascadeType.MERGE})
    @JoinTable(
            name = "role_permissions",
            joinColumns        = @JoinColumn(name = "role_id"),
            inverseJoinColumns = @JoinColumn(name = "permission_id")
    )
    @Builder.Default
    private Set<Permission> permissions = new HashSet<>();

    // Inverse side — user_roles is owned by User entity
    @ManyToMany(mappedBy = "roles", fetch = FetchType.LAZY)
    @Builder.Default
    private Set<User> users = new HashSet<>();

    // Convenience methods for permission management
    public void addPermission(Permission permission) {
        this.permissions.add(permission);
        permission.getRoles().add(this);
    }

    public void removePermission(Permission permission) {
        this.permissions.remove(permission);
        permission.getRoles().remove(this);
    }
}