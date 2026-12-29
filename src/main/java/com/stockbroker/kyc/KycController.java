package com.stockbroker.kyc;

import java.time.Instant;
import java.time.LocalDate;
import java.util.UUID;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import com.stockbroker.auth.AuthenticatedUser;
import com.stockbroker.kyc.KycService.KycSubmissionResult;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Past;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

/**
 * REST endpoints for mock KYC submission and status lookup.
 */
@RestController
@RequestMapping("/api/v1/kyc")
public class KycController {

    private final KycService kycService;

    public KycController(KycService kycService) {
        this.kycService = kycService;
    }

    public record SubmitKycRequest(
            @NotBlank
            @Pattern(regexp = "^[A-Za-z]{5}[0-9]{4}[A-Za-z]$", message = "Invalid PAN-like identifier format")
            String panIdentifier,
            @NotNull @Past LocalDate dateOfBirth,
            @NotBlank @Size(min = 10, max = 500) String address
    ) {}

    public record KycResponse(
            UUID kycId,
            String status,
            Instant reviewedAt,
            UUID tradingAccountId,
            String accountNumber,
            String accountStatus
    ) {}

    public record KycStatusResponse(
            UUID kycId,
            String status,
            Instant reviewedAt
    ) {}

    @PostMapping
    public ResponseEntity<KycResponse> submit(
            @AuthenticationPrincipal AuthenticatedUser principal,
            @Valid @RequestBody SubmitKycRequest request,
            HttpServletRequest httpRequest
    ) {
        KycSubmissionResult result = kycService.submitKyc(
                principal.userId(),
                request.panIdentifier(),
                request.dateOfBirth(),
                request.address(),
                httpRequest.getRemoteAddr()
        );
        return ResponseEntity.status(HttpStatus.CREATED).body(new KycResponse(
                result.application().id(),
                result.application().status().name(),
                result.application().reviewedAt(),
                result.account().id(),
                result.account().accountNumber(),
                result.account().status().name()
        ));
    }

    @GetMapping
    public KycStatusResponse getStatus(@AuthenticationPrincipal AuthenticatedUser principal) {
        return kycService.findByUserId(principal.userId())
                .map(app -> new KycStatusResponse(app.id(), app.status().name(), app.reviewedAt()))
                .orElseGet(() -> new KycStatusResponse(null, KycStatus.NOT_SUBMITTED.name(), null));
    }
}
