package com.stockbroker.auth;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Locale;
import java.util.UUID;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import com.stockbroker.common.ApiException;
import com.stockbroker.common.TokenHasher;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

/**
 * Business logic for user registration and email verification.
 */
@Service
public class AuthService {

    private final UserRepository userRepository;
    private final EmailVerificationTokenRepository tokenRepository;
    private final VerificationEmailSender emailSender;
    private final PasswordEncoder passwordEncoder;
    private final long verificationTokenTtlHours;

    public AuthService(
            UserRepository userRepository,
            EmailVerificationTokenRepository tokenRepository,
            VerificationEmailSender emailSender,
            PasswordEncoder passwordEncoder,
            @Value("${app.auth.verification-token-ttl-hours:24}") long verificationTokenTtlHours
    ) {
        this.userRepository = userRepository;
        this.tokenRepository = tokenRepository;
        this.emailSender = emailSender;
        this.passwordEncoder = passwordEncoder;
        this.verificationTokenTtlHours = verificationTokenTtlHours;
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

    public record MessageResponse(String message) {}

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
}
