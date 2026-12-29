package com.stockbroker.common;

/**
 * Security and financial audit event types.
 */
public enum AuditEventType {
    USER_REGISTERED,
    EMAIL_VERIFIED,
    LOGIN_SUCCESS,
    LOGIN_FAILED,
    ACCOUNT_LOCKED,
    LOGOUT,
    KYC_APPROVED,
    ACCOUNT_ACTIVATED
}
