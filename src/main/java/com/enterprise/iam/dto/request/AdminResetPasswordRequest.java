package com.enterprise.iam.dto.request;

import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import lombok.Getter;
import lombok.Setter;

import java.util.UUID;

@Getter
@Setter
public class AdminResetPasswordRequest {

    @NotNull
    private UUID userId;

    @NotBlank
    @Size(min = 8, max = 128)
    private String newPassword;
}
