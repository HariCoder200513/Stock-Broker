package com.stockbroker.auth;

import java.sql.Timestamp;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

/**
 * JDBC repository for single-use, hashed {@code email_verification_tokens}.
 */
@Repository
public class EmailVerificationTokenRepository {

    private final JdbcClient jdbcClient;

    public EmailVerificationTokenRepository(JdbcClient jdbcClient) {
        this.jdbcClient = jdbcClient;
    }

    public void insert(UUID userId, String tokenHash, Instant expiresAt) {
        jdbcClient.sql("""
                INSERT INTO email_verification_tokens (user_id, token_hash, expires_at)
                VALUES (:userId, :tokenHash, :expiresAt)
                """)
                .param("userId", userId)
                .param("tokenHash", tokenHash)
                .param("expiresAt", Timestamp.from(expiresAt))
                .update();
    }

    /**
     * Atomically marks a valid, unexpired, unused token as consumed and returns its {@code user_id}.
     */
    public Optional<UUID> consumeValidToken(String tokenHash) {
        return jdbcClient.sql("""
                UPDATE email_verification_tokens
                SET used_at = now()
                WHERE token_hash = :tokenHash
                  AND used_at IS NULL
                  AND expires_at > now()
                RETURNING user_id
                """)
                .param("tokenHash", tokenHash)
                .query(UUID.class)
                .optional();
    }
}
