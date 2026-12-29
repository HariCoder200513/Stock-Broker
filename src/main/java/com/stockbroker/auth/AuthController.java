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

import com.stockbroker.auth.AuthService.LoginRequest;
import com.stockbroker.auth.AuthService.MeResponse;
import com.stockbroker.auth.AuthService.MessageResponse;
import com.stockbroker.auth.AuthService.RegisterRequest;
import com.stockbroker.auth.AuthService.RegisterResponse;
import com.stockbroker.auth.AuthService.VerifyEmailRequest;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;

/**
 * HTTP endpoints for user authentication and session management.
 */
@RestController
@RequestMapping("/api/v1/auth")
public class AuthController {

    private final AuthService authService;

    public AuthController(AuthService authService) {
        this.authService = authService;
    }

    @GetMapping("/csrf")
    public Map<String, String> csrf(CsrfToken token) {
        return Map.of(
                "headerName", token.getHeaderName(),
                "token", token.getToken()
        );
    }

    @PostMapping("/register")
    public ResponseEntity<RegisterResponse> register(@Valid @RequestBody RegisterRequest request) {
        RegisterResponse response = authService.register(request);
        return ResponseEntity.status(HttpStatus.CREATED).body(response);
    }

    @PostMapping("/verify-email")
    public MessageResponse verifyEmail(@Valid @RequestBody VerifyEmailRequest request) {
        authService.verifyEmail(request.token());
        return new MessageResponse("Email verified successfully.");
    }

    @PostMapping("/login")
    public MessageResponse login(@Valid @RequestBody LoginRequest request, HttpServletRequest httpRequest) {
        authService.login(request, httpRequest, httpRequest.getRemoteAddr());
        return new MessageResponse("Login successful.");
    }

    @PostMapping("/logout")
    public MessageResponse logout(HttpServletRequest httpRequest) {
        authService.logout(httpRequest);
        return new MessageResponse("Logged out successfully.");
    }

    @GetMapping("/me")
    public MeResponse me(@AuthenticationPrincipal AuthenticatedUser principal) {
        User user = authService.getRequiredUser(principal.userId());
        return new MeResponse(
                user.id(),
                user.fullName(),
                user.email(),
                user.role().name(),
                user.status().name()
        );
    }
}
