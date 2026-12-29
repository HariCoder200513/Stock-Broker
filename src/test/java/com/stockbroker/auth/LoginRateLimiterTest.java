package com.stockbroker.auth;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

class LoginRateLimiterTest {

    @Test
    void blocksRequestsExceedingLimitAndIsolatesKeys() {
        LoginRateLimiter limiter = new LoginRateLimiter(2);

        assertThat(limiter.allowRequest("127.0.0.1|a@example.com")).isTrue();
        assertThat(limiter.allowRequest("127.0.0.1|a@example.com")).isTrue();
        assertThat(limiter.allowRequest("127.0.0.1|a@example.com")).isFalse();

        assertThat(limiter.allowRequest("127.0.0.1|b@example.com")).isTrue();
    }
}
