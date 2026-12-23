package com.stockbroker.auth;

import java.util.Locale;
import java.util.UUID;

import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import com.stockbroker.common.ApiException;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

/**
 * Business logic for user registration.
 */
@Service
public class AuthService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;

    public AuthService(UserRepository userRepository, PasswordEncoder passwordEncoder) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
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

        return new RegisterResponse(
                user.id(),
                user.status().name(),
                "Registration successful."
        );
    }
}
