package com.stockbroker.kyc;

import java.sql.Date;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.LocalDate;
import java.util.Optional;
import java.util.UUID;

import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

/**
 * JDBC repository for {@code kyc_applications}.
 */
@Repository
public class KycRepository {

    private final JdbcClient jdbcClient;

    public KycRepository(JdbcClient jdbcClient) {
        this.jdbcClient = jdbcClient;
    }

    public Optional<KycApplication> findByUserId(UUID userId) {
        return jdbcClient.sql("""
                SELECT id, user_id, pan_identifier, date_of_birth, address, status,
                       reviewed_at, created_at, updated_at
                FROM kyc_applications
                WHERE user_id = :userId
                """)
                .param("userId", userId)
                .query(this::mapRow)
                .optional();
    }

    public KycApplication insertApproved(UUID userId, String panIdentifier, LocalDate dateOfBirth, String address) {
        return jdbcClient.sql("""
                INSERT INTO kyc_applications (user_id, pan_identifier, date_of_birth, address, status, reviewed_at)
                VALUES (:userId, :panIdentifier, :dateOfBirth, :address, :status, now())
                RETURNING id, user_id, pan_identifier, date_of_birth, address, status,
                          reviewed_at, created_at, updated_at
                """)
                .param("userId", userId)
                .param("panIdentifier", panIdentifier)
                .param("dateOfBirth", Date.valueOf(dateOfBirth))
                .param("address", address)
                .param("status", KycStatus.APPROVED.name())
                .query(this::mapRow)
                .single();
    }

    private KycApplication mapRow(ResultSet rs, int rowNum) throws SQLException {
        Timestamp reviewedTs = rs.getTimestamp("reviewed_at");
        return new KycApplication(
                rs.getObject("id", UUID.class),
                rs.getObject("user_id", UUID.class),
                rs.getString("pan_identifier"),
                rs.getDate("date_of_birth").toLocalDate(),
                rs.getString("address"),
                KycStatus.valueOf(rs.getString("status")),
                reviewedTs != null ? reviewedTs.toInstant() : null,
                rs.getTimestamp("created_at").toInstant(),
                rs.getTimestamp("updated_at").toInstant()
        );
    }
}
