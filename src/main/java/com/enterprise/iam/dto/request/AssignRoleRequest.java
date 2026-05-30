package com.enterprise.iam.dto.request;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import lombok.Getter;
import lombok.Setter;

import java.util.UUID;

@Getter
@Setter
public class AssignRoleRequest {

    @NotNull
    private UUID userId;

    @NotBlank
    @Pattern(regexp = "^ROLE_[A-Z_]+$")
    private String roleName;
}
