package com.enterprise.iam.security.filter;

import com.enterprise.iam.security.jwt.JwtTokenProvider;
import com.enterprise.iam.security.service.UserDetailsServiceImpl;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.extern.slf4j.Slf4j;
import org.springframework.lang.NonNull;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

@Slf4j
@Component
public class JwtAuthenticationFilter extends OncePerRequestFilter {

    private static final String AUTHORIZATION_HEADER = "Authorization";
    private static final String BEARER_PREFIX = "Bearer ";

    private final JwtTokenProvider jwtTokenProvider;
    private final UserDetailsServiceImpl userDetailsService;

    public JwtAuthenticationFilter(
            JwtTokenProvider jwtTokenProvider,
            UserDetailsServiceImpl userDetailsService) {
        this.jwtTokenProvider = jwtTokenProvider;
        this.userDetailsService = userDetailsService;
    }

    @Override
    protected void doFilterInternal(
            @NonNull HttpServletRequest request,
            @NonNull HttpServletResponse response,
            @NonNull FilterChain filterChain) throws ServletException, IOException {

        try {
            String jwt = extractJwtFromRequest(request);

            if (StringUtils.hasText(jwt) && jwtTokenProvider.isTokenWellFormed(jwt)) {
                processJwtAuthentication(jwt, request);
            }
            // If no token or malformed: the filter simply continues.
            // Spring Security will then enforce access rules — public endpoints
            // will pass through, protected ones will return 401.

        } catch (Exception ex) {
            // Broad catch: we never want a filter exception to surface as a 500.
            // The SecurityContext remains empty → Spring Security handles 401.
            log.error("Cannot set user authentication in security context: {}", ex.getMessage());
        }

        filterChain.doFilter(request, response);
    }

    /**
     * Extracts and validates the JWT, then populates the SecurityContext.
     *
     * Why do we load UserDetails from DB on every request?
     *  - To detect account disablement, lockout, or role changes that happened
     *    after the token was issued. The JWT itself is immutable once signed.
     *  - For very high-throughput systems, this DB call can be cached (Redis)
     *    with a short TTL, balancing freshness vs performance.
     */
    private void processJwtAuthentication(String jwt, HttpServletRequest request) {
        String username = jwtTokenProvider.extractUsername(jwt);

        // Only process if we have a username and no existing authentication
        // (prevents redundant processing on already-authenticated requests)
        if (StringUtils.hasText(username)
                && SecurityContextHolder.getContext().getAuthentication() == null) {

            UserDetails userDetails = userDetailsService.loadUserByUsername(username);

            if (jwtTokenProvider.validateToken(jwt, userDetails)) {
                // Create authentication token with authorities from UserDetails
                // (not from JWT claims — ensures DB is the source of truth for roles)
                UsernamePasswordAuthenticationToken authToken =
                        new UsernamePasswordAuthenticationToken(
                                userDetails,
                                null,                        // credentials: null after auth
                                userDetails.getAuthorities() // current roles from DB
                        );

                // Attach request metadata (IP, session id) for auditing
                authToken.setDetails(new WebAuthenticationDetailsSource().buildDetails(request));

                // Register authentication in the per-request SecurityContext.
                // Spring Security reads this when enforcing @PreAuthorize or hasRole().
                SecurityContextHolder.getContext().setAuthentication(authToken);

                log.debug("Authenticated user '{}' via JWT for URI: {}",
                        username, request.getRequestURI());
            }
        }
    }

    /**
     * Extracts the raw JWT string from the Authorization header.
     *
     * Expected format: "Authorization: Bearer <token>"
     * Returns null if header is absent, malformed, or doesn't use Bearer scheme.
     */
    private String extractJwtFromRequest(HttpServletRequest request) {
        String bearerToken = request.getHeader(AUTHORIZATION_HEADER);

        if (StringUtils.hasText(bearerToken) && bearerToken.startsWith(BEARER_PREFIX)) {
            return bearerToken.substring(BEARER_PREFIX.length());
        }
        return null;
    }
}
