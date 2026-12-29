package com.stockbroker.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.HttpStatus;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.session.SessionRegistryImpl;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

import com.stockbroker.auth.AuthService.LoginRequest;
import com.stockbroker.auth.AuthService.RegisterRequest;
import com.stockbroker.auth.AuthService.RegisterResponse;
import com.stockbroker.common.ApiException;
import com.stockbroker.common.AuditEventType;
import com.stockbroker.common.AuditService;
import com.stockbroker.common.TokenHasher;

@ExtendWith(MockitoExtension.class)
class AuthServiceTest {

    @Mock
    private UserRepository userRepository;
    @Mock
    private EmailVerificationTokenRepository tokenRepository;
    @Mock
    private VerificationEmailSender emailSender;
    @Mock
    private AuditService auditService;

    private PasswordEncoder passwordEncoder;
    private AuthService authService;

    @BeforeEach
    void setUp() {
        SecurityContextHolder.clearContext();
        passwordEncoder = new BCryptPasswordEncoder(4);
        authService = new AuthService(
                userRepository,
                tokenRepository,
                emailSender,
                passwordEncoder,
                auditService,
                new LoginRateLimiter(20),
                new SessionRegistryImpl(),
                24,
                5,
                15
        );
    }

    @Test
    void registerHashesPasswordAndStoresHashedVerificationToken() {
        UUID userId = UUID.randomUUID();
        when(userRepository.existsByEmailOrPhone("alice@example.com", "+919876543210")).thenReturn(false);
        when(userRepository.insert(eq("Alice"), eq("alice@example.com"), eq("+919876543210"), any(), eq(UserRole.TRADER)))
                .thenReturn(new User(
                        userId, "Alice", "alice@example.com", "+919876543210",
                        "hashed", UserRole.TRADER, UserStatus.PENDING_VERIFICATION,
                        0, null, Instant.now(), Instant.now()
                ));

        RegisterResponse response = authService.register(
                new RegisterRequest("Alice", "Alice@Example.com", "StrongPass123!", "+919876543210"),
                "127.0.0.1"
        );

        assertThat(response.userId()).isEqualTo(userId);
        assertThat(response.status()).isEqualTo("PENDING_VERIFICATION");
        verify(tokenRepository).insert(eq(userId), any(), any());
        verify(emailSender).sendVerificationEmail(eq(userId), eq("alice@example.com"), any());
        verify(auditService).record(eq(userId), eq(AuditEventType.USER_REGISTERED), any(), eq("127.0.0.1"));
    }

    @Test
    void verifyEmailRejectsInvalidOrExpiredToken() {
        when(tokenRepository.consumeValidToken(TokenHasher.sha256Hex("bad-token"))).thenReturn(Optional.empty());

        assertThatThrownBy(() -> authService.verifyEmail("bad-token", "127.0.0.1"))
                .isInstanceOf(ApiException.class)
                .satisfies(ex -> assertThat(((ApiException) ex).getStatus()).isEqualTo(HttpStatus.BAD_REQUEST));
    }

    @Test
    void loginRejectsUnverifiedUserWithGeneric401() {
        UUID userId = UUID.randomUUID();
        String hash = passwordEncoder.encode("StrongPass123!");
        when(userRepository.findByEmail("alice@example.com")).thenReturn(Optional.of(new User(
                userId, "Alice", "alice@example.com", "+919876543210",
                hash, UserRole.TRADER, UserStatus.PENDING_VERIFICATION,
                0, null, Instant.now(), Instant.now()
        )));

        assertThatThrownBy(() -> authService.login(
                new LoginRequest("alice@example.com", "StrongPass123!"),
                new MockHttpServletRequest(),
                "127.0.0.1"
        ))
                .isInstanceOf(ApiException.class)
                .satisfies(ex -> {
                    ApiException apiEx = (ApiException) ex;
                    assertThat(apiEx.getStatus()).isEqualTo(HttpStatus.UNAUTHORIZED);
                    assertThat(apiEx.getMessage()).isEqualTo("Invalid credentials");
                });
    }

    @Test
    void loginCreatesSessionForVerifiedUser() {
        UUID userId = UUID.randomUUID();
        String hash = passwordEncoder.encode("StrongPass123!");
        when(userRepository.findByEmail("alice@example.com")).thenReturn(Optional.of(new User(
                userId, "Alice", "alice@example.com", "+919876543210",
                hash, UserRole.TRADER, UserStatus.EMAIL_VERIFIED,
                0, null, Instant.now(), Instant.now()
        )));

        MockHttpServletRequest request = new MockHttpServletRequest();
        AuthenticatedUser principal = authService.login(
                new LoginRequest("alice@example.com", "StrongPass123!"),
                request,
                "127.0.0.1"
        );

        assertThat(principal.userId()).isEqualTo(userId);
        assertThat(request.getSession(false)).isNotNull();
        verify(userRepository).resetFailedLogins(userId);
        verify(auditService).record(eq(userId), eq(AuditEventType.LOGIN_SUCCESS), any(), eq("127.0.0.1"));
    }
}
