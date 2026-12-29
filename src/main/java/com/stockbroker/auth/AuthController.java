package com.stockbroker.auth;

import java.util.Map;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import com.stockbroker.account.TradingAccountRepository;
import com.stockbroker.auth.AuthService.LoginRequest;
import com.stockbroker.auth.AuthService.MeResponse;
import com.stockbroker.auth.AuthService.MessageResponse;
import com.stockbroker.auth.AuthService.RegisterRequest;
import com.stockbroker.auth.AuthService.RegisterResponse;
import com.stockbroker.auth.AuthService.TradingAccountSummary;
import com.stockbroker.auth.AuthService.VerifyEmailRequest;
import com.stockbroker.kyc.KycService;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;

/**
 * HTTP endpoints for user authentication and session management.
 */
@RestController
@RequestMapping("/api/v1/auth")
public class AuthController {

    private final AuthService authService;
    private final KycService kycService;
    private final TradingAccountRepository accountRepository;

    public AuthController(
            AuthService authService,
            KycService kycService,
            TradingAccountRepository accountRepository
    ) {
        this.authService = authService;
        this.kycService = kycService;
        this.accountRepository = accountRepository;
    }

    @GetMapping("/csrf")
    public Map<String, String> csrf(CsrfToken token) {
        return Map.of(
                "headerName", token.getHeaderName(),
                "token", token.getToken()
        );
    }

    @PostMapping("/register")
    public ResponseEntity<RegisterResponse> register(
            @Valid @RequestBody RegisterRequest request,
            HttpServletRequest httpRequest
    ) {
        RegisterResponse response = authService.register(request, httpRequest.getRemoteAddr());
        return ResponseEntity.status(HttpStatus.CREATED).body(response);
    }

    @PostMapping("/verify-email")
    public MessageResponse verifyEmail(
            @Valid @RequestBody VerifyEmailRequest request,
            HttpServletRequest httpRequest
    ) {
        authService.verifyEmail(request.token(), httpRequest.getRemoteAddr());
        return new MessageResponse("Email verified successfully.");
    }

    @PostMapping("/login")
    public MessageResponse login(@Valid @RequestBody LoginRequest request, HttpServletRequest httpRequest) {
        authService.login(request, httpRequest, httpRequest.getRemoteAddr());
        return new MessageResponse("Login successful.");
    }

    @PostMapping("/logout")
    public MessageResponse logout(
            @AuthenticationPrincipal AuthenticatedUser principal,
            HttpServletRequest httpRequest
    ) {
        authService.logout(principal, httpRequest, httpRequest.getRemoteAddr());
        return new MessageResponse("Logged out successfully.");
    }

    @GetMapping("/me")
    public MeResponse me(@AuthenticationPrincipal AuthenticatedUser principal) {
        User user = authService.getRequiredUser(principal.userId());
        String kycStatus = kycService.getKycStatus(user.id()).name();
        TradingAccountSummary accountSummary = accountRepository.findByUserId(user.id())
                .map(acc -> new TradingAccountSummary(
                        acc.id(),
                        acc.accountNumber(),
                        acc.currency(),
                        acc.status().name(),
                        acc.createdAt()
                ))
                .orElse(null);

        return new MeResponse(
                user.id(),
                user.fullName(),
                user.email(),
                user.role().name(),
                user.status().name(),
                kycStatus,
                accountSummary
        );
    }
}
