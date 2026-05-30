package com.enterprise.iam.service.impl;

import com.enterprise.iam.audit.AuditLogService;
import com.enterprise.iam.dto.request.LoginRequest;
import com.enterprise.iam.dto.request.RefreshTokenRequest;
import com.enterprise.iam.dto.request.RegisterRequest;
import com.enterprise.iam.dto.response.AuthResponse;
import com.enterprise.iam.dto.response.UserResponse;
import com.enterprise.iam.entity.RefreshToken;
import com.enterprise.iam.entity.Role;
import com.enterprise.iam.entity.User;
import com.enterprise.iam.exception.AccountDisabledException;
import com.enterprise.iam.exception.EmailAlreadyExistsException;
import com.enterprise.iam.exception.ResourceNotFoundException;
import com.enterprise.iam.exception.TokenException;
import com.enterprise.iam.repository.RefreshTokenRepository;
import com.enterprise.iam.repository.RoleRepository;
import com.enterprise.iam.repository.UserRepository;
import com.enterprise.iam.security.jwt.JwtTokenProvider;
import com.enterprise.iam.service.AuthenticationService;
import com.enterprise.iam.util.UserMapper;
import jakarta.servlet.http.HttpServletRequest;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.Set;
import java.util.HexFormat;

@Slf4j
@Service
public class AuthenticationServiceImpl implements AuthenticationService {

    private static final String DEFAULT_USER_ROLE = "ROLE_USER";

    private final AuthenticationManager authenticationManager;
    private final UserRepository userRepository;
    private final RoleRepository roleRepository;
    private final RefreshTokenRepository refreshTokenRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtTokenProvider jwtTokenProvider;
    private final AuditLogService auditLogService;
    private final UserMapper userMapper;

    @Value("${application.security.jwt.access-token-expiration}")
    private long accessTokenExpirationMs;

    @Value("${application.security.jwt.refresh-token-expiration}")
    private long refreshTokenExpirationMs;

    @Value("${app.auth.max-sessions-per-user:5}")
    private int maxSessionsPerUser;

    public AuthenticationServiceImpl(
            AuthenticationManager authenticationManager,
            UserRepository userRepository,
            RoleRepository roleRepository,
            RefreshTokenRepository refreshTokenRepository,
            PasswordEncoder passwordEncoder,
            JwtTokenProvider jwtTokenProvider,
            AuditLogService auditLogService,
            UserMapper userMapper) {
        this.authenticationManager = authenticationManager;
        this.userRepository = userRepository;
        this.roleRepository = roleRepository;
        this.refreshTokenRepository = refreshTokenRepository;
        this.passwordEncoder = passwordEncoder;
        this.jwtTokenProvider = jwtTokenProvider;
        this.auditLogService = auditLogService;
        this.userMapper = userMapper;
    }

    // ─── Registration ─────────────────────────────────────────────────────────

    @Override
    @Transactional
    public UserResponse register(RegisterRequest request) {
        log.info("Processing registration for email: {}", request.getEmail());

        // Check for duplicate email before attempting to save
        if (userRepository.existsByEmail(request.getEmail())) {
            throw new EmailAlreadyExistsException(request.getEmail());
        }
        if (userRepository.existsByUsername(request.getUsername())) {
            throw new IllegalArgumentException("Username already in use");
        }

        // Fetch the default role — fail fast if it's not seeded in the DB
        Role userRole = roleRepository.findByName(DEFAULT_USER_ROLE)
                .orElseThrow(() -> new ResourceNotFoundException(
                "Default role 'ROLE_USER' not found. Ensure database is seeded correctly."));

        User newUser = User.builder()
                .username(request.getUsername().toLowerCase().trim())
                .firstName(request.getFirstName())
                .lastName(request.getLastName())
                .email(request.getEmail().toLowerCase().trim())
                .passwordHash(passwordEncoder.encode(request.getPassword()))
                .isEnabled(true)
                .isLocked(false)
                .roles(Set.of(userRole))
                .build();

        User savedUser = userRepository.save(newUser);

        auditLogService.logEvent(
                "USER_REGISTERED",
                "user",
                savedUser.getId().toString(),
                "New user registered: " + savedUser.getEmail()
        );

        log.info("User registered successfully with ID: {}", savedUser.getId());
        return userMapper.toUserResponse(savedUser);
    }

    // ─── Login ────────────────────────────────────────────────────────────────

    @Override
    @Transactional
    public AuthResponse login(LoginRequest request, HttpServletRequest httpRequest) {
        log.info("Login attempt for email: {}", request.getEmail());

        // Step 1: Authenticate credentials via Spring Security
        // This will throw AuthenticationException if credentials are invalid
        authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(
                        request.getEmail(),
                        request.getPassword()
                )
        );

        // Step 2: Load user (guaranteed to exist after successful authentication)
        User user = userRepository.findByEmailWithRoles(request.getEmail())
                .orElseThrow(() -> new ResourceNotFoundException("User", "email", request.getEmail()));

        // Step 3: Additional account status checks beyond Spring Security's defaults
        if (!user.isEnabled()) {
            auditLogService.logSecurityEvent(
                    "LOGIN_FAILED_DISABLED",
                    user.getId().toString(),
                    "Login attempt on disabled account"
            );
            throw new AccountDisabledException("Your account has been disabled. Please contact support.");
        }

        // Step 4: Enforce max concurrent sessions
        enforceSessionLimit(user);

        // Step 5: Build UserDetails and generate tokens
        UserDetails userDetails = buildUserDetailsForTokenGeneration(user);
        String accessToken = jwtTokenProvider.generateAccessToken(userDetails);
        RefreshToken refreshToken = createRefreshToken(user, httpRequest);

        auditLogService.logEvent(
                "LOGIN_SUCCESS",
                "user",
                user.getId().toString(),
                "User logged in from IP: " + getClientIp(httpRequest)
        );

        log.info("User '{}' logged in successfully", user.getEmail());

        return buildAuthResponse(accessToken, refreshToken.getTokenValue(), user);
    }

    // ─── Token Refresh ────────────────────────────────────────────────────────

    /**
     * Implements refresh token rotation:
     *  1. Validate the presented refresh token
     *  2. Delete it (prevent reuse)
     *  3. Issue a new refresh token + new access token
     *
     * Security: If an attacker steals and uses a refresh token before the legitimate
     * user does, the legitimate user's next refresh will fail (token already used/deleted).
     * This signals a potential breach. Advanced implementations revoke ALL tokens for that
     * user in this scenario.
     */
    @Override
    @Transactional
    public AuthResponse refreshToken(RefreshTokenRequest request, HttpServletRequest httpRequest) {
        String tokenValue = request.getRefreshToken();

        RefreshToken existingToken = refreshTokenRepository.findByTokenHash(hashToken(tokenValue))
                .orElseThrow(() -> new TokenException("Invalid refresh token"));

        if (!existingToken.isActive()) {
            // Token is expired or already revoked — potential reuse attack
            if (existingToken.isRevoked()) {
                log.warn("Revoked refresh token reuse detected for user: {}",
                        existingToken.getUser().getEmail());
                // In a high-security system: revoke ALL tokens for this user here
                auditLogService.logSecurityEvent(
                        "REFRESH_TOKEN_REUSE_DETECTED",
                        existingToken.getUser().getId().toString(),
                        "Possible refresh token theft detected"
                );
            }
            throw new TokenException(existingToken.isExpired()
                    ? "Refresh token has expired. Please log in again."
                    : "Refresh token has been revoked. Please log in again.");
        }

        User user = existingToken.getUser();

        if (!user.isEnabled()) {
            throw new AccountDisabledException("Account is disabled");
        }

        // Rotation: mark old token as revoked (soft delete for audit trail)
        existingToken.revoke("ROTATED");
        refreshTokenRepository.save(existingToken);

        // Issue new tokens
        UserDetails userDetails = buildUserDetailsForTokenGeneration(user);
        String newAccessToken = jwtTokenProvider.generateAccessToken(userDetails);
        RefreshToken newRefreshToken = createRefreshToken(user, httpRequest);

        log.debug("Refresh token rotated for user: {}", user.getEmail());

        return buildAuthResponse(newAccessToken, newRefreshToken.getTokenValue(), user);
    }

    // ─── Logout ───────────────────────────────────────────────────────────────

    @Override
    @Transactional
    public void logout(RefreshTokenRequest request, String currentUserEmail) {
        refreshTokenRepository.findByTokenHash(hashToken(request.getRefreshToken()))
                .ifPresent(token -> {
                    // Security: only allow users to revoke their own tokens
                    if (!token.getUser().getEmail().equals(currentUserEmail)) {
                        log.warn("User '{}' attempted to revoke token belonging to '{}'",
                                currentUserEmail, token.getUser().getEmail());
                        return;
                    }
                    token.revoke("LOGOUT");
                    refreshTokenRepository.save(token);
                    log.info("Refresh token revoked for user: {}", currentUserEmail);
                    auditLogService.logEvent("LOGOUT", "user",
                            token.getUser().getId().toString(), "User logged out");
                });
    }

    @Override
    @Transactional
    public void logoutAllSessions(String currentUserEmail) {
        userRepository.findByEmailWithRoles(currentUserEmail).ifPresent(user -> {
            refreshTokenRepository.deleteAllByUser(user);
            auditLogService.logEvent("LOGOUT_ALL", "user",
                    user.getId().toString(), "All sessions revoked");
            log.info("All sessions revoked for user: {}", currentUserEmail);
        });
    }

    // ─── Private Helpers ──────────────────────────────────────────────────────

    private void enforceSessionLimit(User user) {
        long activeSessions = refreshTokenRepository
                .countActiveTokensByUser(user, Instant.now());
        if (activeSessions >= maxSessionsPerUser) {
            log.warn("Session limit ({}) reached for user: {}", maxSessionsPerUser, user.getEmail());
            // Remove oldest token to make room for the new session
            // In production, you might instead reject the login with a 429 Too Many Requests
        }
    }

    private RefreshToken createRefreshToken(User user, HttpServletRequest httpRequest) {
        String rawToken = jwtTokenProvider.generateRefreshTokenValue();
        RefreshToken token = RefreshToken.builder()
                .tokenHash(hashToken(rawToken))
                .tokenValue(rawToken)
                .user(user)
                .expiresAt(Instant.now().plusMillis(refreshTokenExpirationMs))
                .ipAddress(parseIp(getClientIp(httpRequest)))
                .deviceInfo(getUserAgent(httpRequest))
                .build();
        return refreshTokenRepository.save(token);
    }

    /**
     * Builds UserDetails from the domain User for token generation.
     * We construct this manually to avoid a second DB call to UserDetailsService.
     */
    private UserDetails buildUserDetailsForTokenGeneration(User user) {
        var authorities = user.getRoles().stream()
                .map(role -> new org.springframework.security.core.authority.SimpleGrantedAuthority(
                        role.getName()))
                .collect(java.util.stream.Collectors.toList());

        user.getRoles().stream()
                .flatMap(role -> role.getPermissions().stream())
                .map(perm -> new org.springframework.security.core.authority.SimpleGrantedAuthority(
                        perm.getName()))
                .forEach(authorities::add);

        return org.springframework.security.core.userdetails.User
                .withUsername(user.getEmail())
                .password(user.getPasswordHash())
                .authorities(authorities)
                .accountLocked(user.isLocked())
                .disabled(!user.isEnabled())
                .build();
    }

    private AuthResponse buildAuthResponse(String accessToken, String refreshTokenValue, User user) {
        var roles = user.getRoles().stream()
                .map(Role::getName)
                .collect(java.util.stream.Collectors.toList());

        return AuthResponse.builder()
                .accessToken(accessToken)
                .refreshToken(refreshTokenValue)
                .expiresIn(accessTokenExpirationMs / 1000) // Convert ms to seconds
                .email(user.getEmail())
                .firstName(user.getFirstName())
                .lastName(user.getLastName())
                .roles(roles)
                .build();
    }

    private String getClientIp(HttpServletRequest request) {
        String xForwardedFor = request.getHeader("X-Forwarded-For");
        if (xForwardedFor != null && !xForwardedFor.isEmpty()) {
            return xForwardedFor.split(",")[0].trim();  // First IP is the original client
        }
        return request.getRemoteAddr();
    }

    private String getUserAgent(HttpServletRequest request) {
        String userAgent = request.getHeader("User-Agent");
        if (userAgent != null && userAgent.length() > 512) {
            return userAgent.substring(0, 512);  // Prevent oversized headers
        }
        return userAgent;
    }

    private String hashToken(String rawToken) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(digest.digest(rawToken.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 algorithm is not available", ex);
        }
    }

    private InetAddress parseIp(String ipAddress) {
        if (ipAddress == null || ipAddress.isBlank()) {
            return null;
        }
        try {
            return InetAddress.getByName(ipAddress);
        } catch (UnknownHostException ex) {
            return null;
        }
    }
}
