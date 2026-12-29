package com.stockbroker.account;

import java.time.Instant;
import java.util.UUID;

public record TradingAccount(
        UUID id,
        UUID userId,
        String accountNumber,
        String currency,
        AccountStatus status,
        Instant createdAt,
        Instant updatedAt
) {}
