package com.stockbroker.account;

import java.security.SecureRandom;
import java.util.Map;
import java.util.UUID;

import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import com.stockbroker.common.ApiException;
import com.stockbroker.common.AuditEventType;
import com.stockbroker.common.AuditService;

/**
 * Manages trading account activation and active-account enforcement.
 */
@Service
public class TradingAccountService {

    private static final SecureRandom RANDOM = new SecureRandom();

    private final TradingAccountRepository accountRepository;
    private final AuditService auditService;

    public TradingAccountService(TradingAccountRepository accountRepository, AuditService auditService) {
        this.accountRepository = accountRepository;
        this.auditService = auditService;
    }

    @Transactional
    public TradingAccount activateAccountIfAbsent(UUID userId, String ipAddress) {
        return accountRepository.findByUserId(userId)
                .orElseGet(() -> {
                    String accountNumber = generateAccountNumber();
                    TradingAccount account = accountRepository.createActiveInrAccount(userId, accountNumber);
                    auditService.record(
                            userId,
                            AuditEventType.ACCOUNT_ACTIVATED,
                            Map.of("accountId", account.id().toString(), "currency", account.currency()),
                            ipAddress
                    );
                    return account;
                });
    }

    public TradingAccount getAccountForUser(UUID userId) {
        return accountRepository.findByUserId(userId)
                .orElseThrow(() -> new ApiException(
                        HttpStatus.NOT_FOUND,
                        "ACCOUNT_NOT_FOUND",
                        "Trading account has not been activated yet. Complete KYC first."
                ));
    }

    public TradingAccount requireActiveAccount(UUID userId) {
        TradingAccount account = getAccountForUser(userId);
        if (account.status() != AccountStatus.ACTIVE) {
            throw new ApiException(
                    HttpStatus.FORBIDDEN,
                    "ACCOUNT_NOT_ACTIVE",
                    "Trading account is not active"
            );
        }
        return account;
    }

    private String generateAccountNumber() {
        long suffix = 100_000_000_000L + (Math.abs(RANDOM.nextLong()) % 900_000_000_000L);
        return "SB" + suffix;
    }
}
