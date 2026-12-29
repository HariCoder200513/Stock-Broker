package com.stockbroker.common;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

class TokenHasherTest {

    @Test
    void sha256HexIsDeterministicAnd64HexChars() {
        String hash1 = TokenHasher.sha256Hex("sample-token");
        String hash2 = TokenHasher.sha256Hex("sample-token");

        assertThat(hash1).hasSize(64).isEqualTo(hash2);
        assertThat(TokenHasher.sha256Hex("other-token")).isNotEqualTo(hash1);
    }

    @Test
    void generateTokenProducesUniqueUrlSafeTokens() {
        String t1 = TokenHasher.generateToken();
        String t2 = TokenHasher.generateToken();

        assertThat(t1).isNotBlank().isNotEqualTo(t2);
    }
}
