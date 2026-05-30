package com.enterprise.iam.service;

import com.enterprise.iam.dto.request.LoginRequest;
import com.enterprise.iam.dto.request.RefreshTokenRequest;
import com.enterprise.iam.dto.request.RegisterRequest;
import com.enterprise.iam.dto.response.AuthResponse;
import com.enterprise.iam.dto.response.UserResponse;
import jakarta.servlet.http.HttpServletRequest;

public interface AuthenticationService {

    UserResponse register(RegisterRequest request);

    AuthResponse login(LoginRequest request, HttpServletRequest httpRequest);

    AuthResponse refreshToken(RefreshTokenRequest request, HttpServletRequest httpRequest);

    void logout(RefreshTokenRequest request, String currentUserEmail);

    void logoutAllSessions(String currentUserEmail);
}
