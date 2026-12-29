package com.stockbroker.kyc;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.time.Instant;
import java.time.LocalDate;
import java.util.Optional;
import java.util.UUID;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.HttpStatus;

import com.stockbroker.account.AccountStatus;
import com.stockbroker.account.TradingAccount;
import com.stockbroker.account.TradingAccountService;
import com.stockbroker.common.ApiException;
import com.stockbroker.common.AuditEventType;
import com.stockbroker.common.AuditService;
import com.stockbroker.kyc.KycService.KycSubmissionResult;

@ExtendWith(MockitoExtension.class)
class KycServiceTest {

    @Mock
    private KycRepository kycRepository;
    @Mock
    private TradingAccountService accountService;
    @Mock
    private AuditService auditService;

    private KycService kycService;

    @BeforeEach
    void setUp() {
        kycService = new KycService(kycRepository, accountService, auditService);
    }

    @Test
    void submitKycRejectsUnderageApplicant() {
        UUID userId = UUID.randomUUID();
        LocalDate dob = LocalDate.now().minusYears(16);

        assertThatThrownBy(() -> kycService.submitKyc(userId, "ABCDE1234F", dob, "123 Main Street", "127.0.0.1"))
                .isInstanceOf(ApiException.class)
                .satisfies(ex -> assertThat(((ApiException) ex).getStatus()).isEqualTo(HttpStatus.BAD_REQUEST));
    }

    @Test
    void submitKycApprovesAndActivatesTradingAccount() {
        UUID userId = UUID.randomUUID();
        UUID kycId = UUID.randomUUID();
        UUID accountId = UUID.randomUUID();
        LocalDate dob = LocalDate.of(1995, 5, 15);

        when(kycRepository.findByUserId(userId)).thenReturn(Optional.empty());
        when(kycRepository.insertApproved(userId, "ABCDE1234F", dob, "123 Main Street"))
                .thenReturn(new KycApplication(
                        kycId, userId, "ABCDE1234F", dob, "123 Main Street",
                        KycStatus.APPROVED, Instant.now(), Instant.now(), Instant.now()
                ));
        when(accountService.activateAccountIfAbsent(userId, "127.0.0.1"))
                .thenReturn(new TradingAccount(
                        accountId, userId, "SB123456789012", "INR", AccountStatus.ACTIVE,
                        Instant.now(), Instant.now()
                ));

        KycSubmissionResult result = kycService.submitKyc(
                userId, "abcde1234f", dob, "123 Main Street", "127.0.0.1"
        );

        assertThat(result.application().status()).isEqualTo(KycStatus.APPROVED);
        assertThat(result.account().status()).isEqualTo(AccountStatus.ACTIVE);
        verify(auditService).record(eq(userId), eq(AuditEventType.KYC_APPROVED), any(), eq("127.0.0.1"));
    }
}
