package com.enterprise.iam.dto.response;

import lombok.Builder;
import lombok.Getter;

import java.util.List;

@Getter
@Builder
public class AuthResponse {

    @Builder.Default
    private String tokenType = "Bearer";

    private String accessToken;
    private String refreshToken;
    private long expiresIn;
    private String email;
    private String firstName;
    private String lastName;
    private List<String> roles;
}
