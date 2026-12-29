package com.stockbroker.kyc;

import java.time.Instant;
import java.time.LocalDate;
import java.util.UUID;

public record KycApplication(
        UUID id,
        UUID userId,
        String panIdentifier,
        LocalDate dateOfBirth,
        String address,
        KycStatus status,
        Instant reviewedAt,
        Instant createdAt,
        Instant updatedAt
) {}
