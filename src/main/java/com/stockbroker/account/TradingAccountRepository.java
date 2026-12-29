package com.stockbroker.account;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.Optional;
import java.util.UUID;

import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

/**
 * JDBC repository for {@code trading_accounts}.
 */
@Repository
public class TradingAccountRepository {

    private final JdbcClient jdbcClient;

    public TradingAccountRepository(JdbcClient jdbcClient) {
        this.jdbcClient = jdbcClient;
    }

    public Optional<TradingAccount> findByUserId(UUID userId) {
        return jdbcClient.sql("""
                SELECT id, user_id, account_number, currency, status, created_at, updated_at
                FROM trading_accounts
                WHERE user_id = :userId
                """)
                .param("userId", userId)
                .query(this::mapRow)
                .optional();
    }

    public TradingAccount createActiveInrAccount(UUID userId, String accountNumber) {
        return jdbcClient.sql("""
                INSERT INTO trading_accounts (user_id, account_number, currency, status)
                VALUES (:userId, :accountNumber, 'INR', :status)
                RETURNING id, user_id, account_number, currency, status, created_at, updated_at
                """)
                .param("userId", userId)
                .param("accountNumber", accountNumber)
                .param("status", AccountStatus.ACTIVE.name())
                .query(this::mapRow)
                .single();
    }

    private TradingAccount mapRow(ResultSet rs, int rowNum) throws SQLException {
        return new TradingAccount(
                rs.getObject("id", UUID.class),
                rs.getObject("user_id", UUID.class),
                rs.getString("account_number"),
                rs.getString("currency"),
                AccountStatus.valueOf(rs.getString("status")),
                rs.getTimestamp("created_at").toInstant(),
                rs.getTimestamp("updated_at").toInstant()
        );
    }
}
