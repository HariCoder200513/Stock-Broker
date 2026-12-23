package com.stockbroker.auth;

import java.time.Instant;
import java.util.UUID;

public record User(
        UUID id,
        String fullName,
        String email,
        String phoneNumber,
        String passwordHash,
        UserRole role,
        UserStatus status,
        int failedLoginAttempts,
        Instant lockedUntil,
        Instant createdAt,
        Instant updatedAt
) {}
