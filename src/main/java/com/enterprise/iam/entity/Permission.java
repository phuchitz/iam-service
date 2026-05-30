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
 * Represents a fine-grained permission atom in the RBAC model.
 *
 * Permissions follow the "resource:action" naming convention (e.g. user:read,
 * report:export). They are never assigned to users directly — they belong to
 * Roles, and Roles are assigned to users. This two-layer design lets admins
 * reason about "what can this user do?" at the role level without managing
 * hundreds of individual permission assignments per user.
 */
@Entity
@Table(
        name = "permissions",
        indexes = {
                @Index(name = "idx_permissions_name",     columnList = "name"),
                @Index(name = "idx_permissions_resource", columnList = "resource")
        }
)
@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
@Builder
@EqualsAndHashCode(of = "id", callSuper = false)
@ToString(exclude = "roles")
public class Permission extends BaseEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    @Column(updatable = false, nullable = false)
    private UUID id;

    @NotBlank
    @Size(max = 100)
    @Pattern(regexp = "^[a-z]+:[a-z_]+$", message = "Permission name must follow resource:action pattern")
    @Column(nullable = false, unique = true, length = 100)
    private String name;  // e.g. "user:read"

    @NotBlank
    @Size(max = 50)
    @Column(nullable = false, length = 50)
    private String resource;  // e.g. "user"

    @NotBlank
    @Size(max = 50)
    @Column(nullable = false, length = 50)
    private String action;  // e.g. "read"

    @Size(max = 255)
    @Column(length = 255)
    private String description;

    // Inverse side of role_permissions join table.
    // mappedBy points to the owning side in Role.
    @ManyToMany(mappedBy = "permissions", fetch = FetchType.LAZY)
    @Builder.Default
    private Set<Role> roles = new HashSet<>();
}