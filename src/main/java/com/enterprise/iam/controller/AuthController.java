package com.enterprise.iam.controller;

import com.enterprise.iam.dto.request.LoginRequest;
import com.enterprise.iam.dto.request.RefreshTokenRequest;
import com.enterprise.iam.dto.request.RegisterRequest;
import com.enterprise.iam.dto.response.ApiResponse;
import com.enterprise.iam.dto.response.AuthResponse;
import com.enterprise.iam.dto.response.UserResponse;
import com.enterprise.iam.service.AuthenticationService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.slf4j.MDC;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/v1/auth")
@RequiredArgsConstructor
@Tag(name = "Authentication", description = "Registration, login, refresh, and logout APIs")
public class AuthController {

    private final AuthenticationService authenticationService;

    @PostMapping("/register")
    @Operation(summary = "Register a new user")
    public ResponseEntity<ApiResponse<UserResponse>> register(@Valid @RequestBody RegisterRequest request) {
        UserResponse user = authenticationService.register(request);
        return ResponseEntity.status(HttpStatus.CREATED).body(success("User registered", user));
    }

    @PostMapping("/login")
    @Operation(summary = "Authenticate and issue tokens")
    public ResponseEntity<ApiResponse<AuthResponse>> login(
            @Valid @RequestBody LoginRequest request,
            HttpServletRequest httpRequest
    ) {
        return ResponseEntity.ok(success("Login successful", authenticationService.login(request, httpRequest)));
    }

    @PostMapping("/refresh")
    @Operation(summary = "Rotate refresh token and issue a new access token")
    public ResponseEntity<ApiResponse<AuthResponse>> refresh(
            @Valid @RequestBody RefreshTokenRequest request,
            HttpServletRequest httpRequest
    ) {
        return ResponseEntity.ok(success("Token refreshed", authenticationService.refreshToken(request, httpRequest)));
    }

    @PostMapping("/logout")
    @Operation(summary = "Logout current session")
    public ResponseEntity<ApiResponse<Void>> logout(
            @Valid @RequestBody RefreshTokenRequest request,
            Authentication authentication
    ) {
        authenticationService.logout(request, authentication.getName());
        return ResponseEntity.ok(success("Logout successful", null));
    }

    @PostMapping("/logout-all")
    @Operation(summary = "Logout all sessions")
    public ResponseEntity<ApiResponse<Void>> logoutAll(Authentication authentication) {
        authenticationService.logoutAllSessions(authentication.getName());
        return ResponseEntity.ok(success("All sessions revoked", null));
    }

    private <T> ApiResponse<T> success(String message, T data) {
        return ApiResponse.<T>builder()
                .success(true)
                .message(message)
                .requestId(MDC.get("requestId"))
                .data(data)
                .build();
    }
}
