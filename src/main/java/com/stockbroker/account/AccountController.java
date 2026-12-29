package com.stockbroker.account;

import java.time.Instant;
import java.util.UUID;

import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import com.stockbroker.auth.AuthenticatedUser;

/**
 * Exposes trading account details for the authenticated user.
 */
@RestController
@RequestMapping("/api/v1/account")
public class AccountController {

    private final TradingAccountService accountService;

    public AccountController(TradingAccountService accountService) {
        this.accountService = accountService;
    }

    public record AccountResponse(
            UUID id,
            String accountNumber,
            String currency,
            String status,
            Instant createdAt
    ) {}

    @GetMapping
    public AccountResponse getAccount(@AuthenticationPrincipal AuthenticatedUser principal) {
        TradingAccount account = accountService.getAccountForUser(principal.userId());
        return new AccountResponse(
                account.id(),
                account.accountNumber(),
                account.currency(),
                account.status().name(),
                account.createdAt()
        );
    }
}
