package com.stockbroker.auth;

import java.util.UUID;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Component;

/**
 * Development email sender stub. Never logs raw tokens or PII.
 */
@Component
public class LoggingVerificationEmailSender implements VerificationEmailSender {

    private static final Logger log = LoggerFactory.getLogger(LoggingVerificationEmailSender.class);

    @Override
    @Async
    public void sendVerificationEmail(UUID userId, String email, String rawToken) {
        log.info("Verification email dispatched asynchronously for userId={}", userId);
    }
}
