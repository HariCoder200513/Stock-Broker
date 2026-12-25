package com.stockbroker.auth;

import java.util.UUID;

/**
 * Sends email-verification tokens asynchronously.
 */
public interface VerificationEmailSender {

    void sendVerificationEmail(UUID userId, String email, String rawToken);
}
