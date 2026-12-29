package com.stockbroker.auth;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Locale;
import java.util.UUID;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.session.SessionInformation;
import org.springframework.security.core.session.SessionRegistry;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import com.stockbroker.common.ApiException;
import com.stockbroker.common.TokenHasher;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

/**
 * Business logic for registration, email verification, login with lockout, and sessions.
 */
@Service
public class AuthService {

    private final UserRepository userRepository;
    private final EmailVerificationTokenRepository tokenRepository;
    private final VerificationEmailSender emailSender;
    private final PasswordEncoder passwordEncoder;
    private final LoginRateLimiter rateLimiter;
    private final SessionRegistry sessionRegistry;
    private final long verificationTokenTtlHours;
    private final int maxFailedAttempts;
    private final long lockoutMinutes;

    public AuthService(
            UserRepository userRepository,
            EmailVerificationTokenRepository tokenRepository,
            VerificationEmailSender emailSender,
            PasswordEncoder passwordEncoder,
            LoginRateLimiter rateLimiter,
            SessionRegistry sessionRegistry,
            @Value("${app.auth.verification-token-ttl-hours:24}") long verificationTokenTtlHours,
            @Value("${app.auth.max-failed-login-attempts:5}") int maxFailedAttempts,
            @Value("${app.auth.lockout-minutes:15}") long lockoutMinutes
    ) {
        this.userRepository = userRepository;
        this.tokenRepository = tokenRepository;
        this.emailSender = emailSender;
        this.passwordEncoder = passwordEncoder;
        this.rateLimiter = rateLimiter;
        this.sessionRegistry = sessionRegistry;
        this.verificationTokenTtlHours = verificationTokenTtlHours;
        this.maxFailedAttempts = maxFailedAttempts;
        this.lockoutMinutes = lockoutMinutes;
    }

    public record RegisterRequest(
            @NotBlank @Size(min = 2, max = 150) String fullName,
            @NotBlank @Email @Size(max = 255) String email,
            @NotBlank @Size(min = 10, max = 128) String password,
            @NotBlank @Pattern(regexp = "^\\+?[0-9]{10,15}$", message = "Phone number must be 10-15 digits")
            String phoneNumber
    ) {}

    public record RegisterResponse(
            UUID userId,
            String status,
            String message
    ) {}

    public record VerifyEmailRequest(@NotBlank String token) {}

    public record LoginRequest(@NotBlank @Email String email, @NotBlank String password) {}

    public record MessageResponse(String message) {}

    public record MeResponse(
            UUID userId,
            String fullName,
            String email,
            String role,
            String status
    ) {}

    @Transactional
    public RegisterResponse register(RegisterRequest request) {
        String normalizedEmail = request.email().trim().toLowerCase(Locale.ROOT);
        String normalizedPhone = request.phoneNumber().trim();

        if (userRepository.existsByEmailOrPhone(normalizedEmail, normalizedPhone)) {
            throw new ApiException(
                    HttpStatus.CONFLICT,
                    "USER_ALREADY_EXISTS",
                    "An account with the provided email or phone number already exists"
            );
        }

        String passwordHash = passwordEncoder.encode(request.password());
        User user = userRepository.insert(
                request.fullName().trim(),
                normalizedEmail,
                normalizedPhone,
                passwordHash,
                UserRole.TRADER
        );

        String rawToken = TokenHasher.generateToken();
        String tokenHash = TokenHasher.sha256Hex(rawToken);
        Instant expiresAt = Instant.now().plus(verificationTokenTtlHours, ChronoUnit.HOURS);
        tokenRepository.insert(user.id(), tokenHash, expiresAt);

        emailSender.sendVerificationEmail(user.id(), user.email(), rawToken);

        return new RegisterResponse(
                user.id(),
                user.status().name(),
                "Registration successful. Please verify your email address."
        );
    }

    @Transactional
    public void verifyEmail(String rawToken) {
        String tokenHash = TokenHasher.sha256Hex(rawToken.trim());
        UUID userId = tokenRepository.consumeValidToken(tokenHash)
                .orElseThrow(() -> new ApiException(
                        HttpStatus.BAD_REQUEST,
                        "INVALID_OR_EXPIRED_TOKEN",
                        "Verification token is invalid or has expired"
                ));

        userRepository.markEmailVerified(userId);
    }

    public AuthenticatedUser login(LoginRequest request, HttpServletRequest httpRequest, String ipAddress) {
        String normalizedEmail = request.email().trim().toLowerCase(Locale.ROOT);

        if (!rateLimiter.allowRequest(ipAddress + "|" + normalizedEmail)) {
            throw new ApiException(
                    HttpStatus.TOO_MANY_REQUESTS,
                    "RATE_LIMITED",
                    "Too many login attempts. Please try again later."
            );
        }

        User user = userRepository.findByEmail(normalizedEmail).orElse(null);
        if (user == null) {
            throw invalidCredentials();
        }

        Instant now = Instant.now();
        if (user.lockedUntil() != null && user.lockedUntil().isAfter(now)) {
            throw invalidCredentials();
        }

        if (!passwordEncoder.matches(request.password(), user.passwordHash())) {
            userRepository.recordFailedLogin(
                    user.id(),
                    maxFailedAttempts,
                    now.plus(lockoutMinutes, ChronoUnit.MINUTES)
            );
            throw invalidCredentials();
        }

        if (user.status() != UserStatus.EMAIL_VERIFIED) {
            throw invalidCredentials();
        }

        userRepository.resetFailedLogins(user.id());

        AuthenticatedUser principal = new AuthenticatedUser(
                user.id(),
                user.email(),
                user.role(),
                user.status()
        );
        UsernamePasswordAuthenticationToken auth = new UsernamePasswordAuthenticationToken(
                principal,
                null,
                principal.getAuthorities()
        );
        SecurityContext context = SecurityContextHolder.createEmptyContext();
        context.setAuthentication(auth);
        SecurityContextHolder.setContext(context);

        HttpSession session = httpRequest.getSession(true);
        httpRequest.changeSessionId();
        session.setAttribute(HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY, context);
        sessionRegistry.registerNewSession(session.getId(), principal);

        return principal;
    }

    public void logout(HttpServletRequest request) {
        HttpSession session = request.getSession(false);
        if (session != null) {
            sessionRegistry.removeSessionInformation(session.getId());
            session.invalidate();
        }
        SecurityContextHolder.clearContext();
    }

    public void revokeAllSessions(UUID userId) {
        for (Object principal : sessionRegistry.getAllPrincipals()) {
            if (principal instanceof AuthenticatedUser authUser && authUser.userId().equals(userId)) {
                for (SessionInformation info : sessionRegistry.getAllSessions(principal, false)) {
                    info.expireNow();
                }
            }
        }
    }

    public User getRequiredUser(UUID userId) {
        return userRepository.findById(userId)
                .orElseThrow(() -> new ApiException(HttpStatus.NOT_FOUND, "USER_NOT_FOUND", "User not found"));
    }

    private ApiException invalidCredentials() {
        return new ApiException(HttpStatus.UNAUTHORIZED, "INVALID_CREDENTIALS", "Invalid credentials");
    }
}
