package com.stockbroker.common;

import java.util.Map;
import java.util.UUID;

import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;

/**
 * Persists immutable audit events to {@code audit_events}.
 */
@Service
public class AuditService {

    private final JdbcClient jdbcClient;
    private final ObjectMapper objectMapper;

    public AuditService(JdbcClient jdbcClient, ObjectMapper objectMapper) {
        this.jdbcClient = jdbcClient;
        this.objectMapper = objectMapper;
    }

    public void record(UUID userId, AuditEventType eventType, Map<String, Object> metadata, String ipAddress) {
        String metadataJson = serializeMetadata(metadata);
        jdbcClient.sql("""
                INSERT INTO audit_events (user_id, event_type, metadata, ip_address)
                VALUES (:userId, :eventType, CAST(:metadata AS jsonb), :ipAddress)
                """)
                .param("userId", userId)
                .param("eventType", eventType.name())
                .param("metadata", metadataJson)
                .param("ipAddress", ipAddress)
                .update();
    }

    private String serializeMetadata(Map<String, Object> metadata) {
        if (metadata == null || metadata.isEmpty()) {
            return "{}";
        }
        try {
            return objectMapper.writeValueAsString(metadata);
        } catch (JsonProcessingException ex) {
            throw new IllegalStateException("Failed to serialize audit metadata", ex);
        }
    }
}
