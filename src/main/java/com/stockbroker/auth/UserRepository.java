package com.stockbroker.auth;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

/**
 * Data access layer for the {@code users} table.
 */
@Repository
public class UserRepository {

    private final JdbcClient jdbcClient;

    public UserRepository(JdbcClient jdbcClient) {
        this.jdbcClient = jdbcClient;
    }

    public boolean existsByEmailOrPhone(String email, String phoneNumber) {
        Integer count = jdbcClient.sql("""
                SELECT COUNT(1)
                FROM users
                WHERE email = :email OR phone_number = :phoneNumber
                """)
                .param("email", email)
                .param("phoneNumber", phoneNumber)
                .query(Integer.class)
                .single();
        return count != null && count > 0;
    }

    public User insert(String fullName, String email, String phoneNumber, String passwordHash, UserRole role) {
        return jdbcClient.sql("""
                INSERT INTO users (full_name, email, phone_number, password_hash, role, status)
                VALUES (:fullName, :email, :phoneNumber, :passwordHash, :role, :status)
                RETURNING id, full_name, email, phone_number, password_hash, role, status,
                          failed_login_attempts, locked_until, created_at, updated_at
                """)
                .param("fullName", fullName)
                .param("email", email)
                .param("phoneNumber", phoneNumber)
                .param("passwordHash", passwordHash)
                .param("role", role.name())
                .param("status", UserStatus.PENDING_VERIFICATION.name())
                .query(this::mapRow)
                .single();
    }

    public Optional<User> findByEmail(String email) {
        return jdbcClient.sql("""
                SELECT id, full_name, email, phone_number, password_hash, role, status,
                       failed_login_attempts, locked_until, created_at, updated_at
                FROM users
                WHERE email = :email
                """)
                .param("email", email)
                .query(this::mapRow)
                .optional();
    }

    public Optional<User> findById(UUID id) {
        return jdbcClient.sql("""
                SELECT id, full_name, email, phone_number, password_hash, role, status,
                       failed_login_attempts, locked_until, created_at, updated_at
                FROM users
                WHERE id = :id
                """)
                .param("id", id)
                .query(this::mapRow)
                .optional();
    }

    public void markEmailVerified(UUID userId) {
        jdbcClient.sql("""
                UPDATE users
                SET status = :status,
                    updated_at = now()
                WHERE id = :id
                """)
                .param("status", UserStatus.EMAIL_VERIFIED.name())
                .param("id", userId)
                .update();
    }

    public int recordFailedLogin(UUID userId, int maxAttempts, Instant lockUntil) {
        Integer attempts = jdbcClient.sql("""
                UPDATE users
                SET failed_login_attempts = failed_login_attempts + 1,
                    locked_until = CASE
                        WHEN failed_login_attempts + 1 >= :maxAttempts THEN :lockUntil
                        ELSE locked_until
                    END,
                    updated_at = now()
                WHERE id = :id
                RETURNING failed_login_attempts
                """)
                .param("maxAttempts", maxAttempts)
                .param("lockUntil", Timestamp.from(lockUntil))
                .param("id", userId)
                .query(Integer.class)
                .single();
        return attempts != null ? attempts : 0;
    }

    public void resetFailedLogins(UUID userId) {
        jdbcClient.sql("""
                UPDATE users
                SET failed_login_attempts = 0,
                    locked_until = NULL,
                    updated_at = now()
                WHERE id = :id
                """)
                .param("id", userId)
                .update();
    }

    private User mapRow(ResultSet rs, int rowNum) throws SQLException {
        Timestamp lockedTs = rs.getTimestamp("locked_until");
        return new User(
                rs.getObject("id", UUID.class),
                rs.getString("full_name"),
                rs.getString("email"),
                rs.getString("phone_number"),
                rs.getString("password_hash"),
                UserRole.valueOf(rs.getString("role")),
                UserStatus.valueOf(rs.getString("status")),
                rs.getInt("failed_login_attempts"),
                lockedTs != null ? lockedTs.toInstant() : null,
                rs.getTimestamp("created_at").toInstant(),
                rs.getTimestamp("updated_at").toInstant()
        );
    }
}
