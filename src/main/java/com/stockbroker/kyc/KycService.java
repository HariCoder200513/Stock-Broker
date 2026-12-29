package com.stockbroker.kyc;

import java.time.LocalDate;
import java.time.Period;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import com.stockbroker.account.TradingAccount;
import com.stockbroker.account.TradingAccountService;
import com.stockbroker.common.ApiException;
import com.stockbroker.common.AuditEventType;
import com.stockbroker.common.AuditService;

/**
 * Handles mock KYC submission, auto-approval, and synchronous trading account activation.
 */
@Service
public class KycService {

    private final KycRepository kycRepository;
    private final TradingAccountService accountService;
    private final AuditService auditService;

    public KycService(
            KycRepository kycRepository,
            TradingAccountService accountService,
            AuditService auditService
    ) {
        this.kycRepository = kycRepository;
        this.accountService = accountService;
        this.auditService = auditService;
    }

    public record KycSubmissionResult(KycApplication application, TradingAccount account) {}

    @Transactional
    public KycSubmissionResult submitKyc(
            UUID userId,
            String panIdentifier,
            LocalDate dateOfBirth,
            String address,
            String ipAddress
    ) {
        if (Period.between(dateOfBirth, LocalDate.now()).getYears() < 18) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "UNDERAGE_APPLICANT",
                    "Applicant must be at least 18 years old");
        }

        kycRepository.findByUserId(userId).ifPresent(existing -> {
            if (existing.status() == KycStatus.APPROVED) {
                throw new ApiException(HttpStatus.CONFLICT, "KYC_ALREADY_APPROVED",
                        "KYC is already approved");
            }
            throw new ApiException(HttpStatus.CONFLICT, "KYC_ALREADY_SUBMITTED",
                    "KYC application already exists");
        });

        String normalizedPan = panIdentifier.trim().toUpperCase(Locale.ROOT);
        KycApplication application = kycRepository.insertApproved(
                userId,
                normalizedPan,
                dateOfBirth,
                address.trim()
        );

        auditService.record(
                userId,
                AuditEventType.KYC_APPROVED,
                Map.of("kycId", application.id().toString()),
                ipAddress
        );

        TradingAccount account = accountService.activateAccountIfAbsent(userId, ipAddress);
        return new KycSubmissionResult(application, account);
    }

    public Optional<KycApplication> findByUserId(UUID userId) {
        return kycRepository.findByUserId(userId);
    }

    public KycStatus getKycStatus(UUID userId) {
        return kycRepository.findByUserId(userId)
                .map(KycApplication::status)
                .orElse(KycStatus.NOT_SUBMITTED);
    }
}
