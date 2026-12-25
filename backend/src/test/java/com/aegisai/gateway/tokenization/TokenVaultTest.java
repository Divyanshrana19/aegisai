package com.aegisai.gateway.tokenization;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.aegisai.gateway.common.EntityCategory;
import com.aegisai.gateway.tokenization.TokenVault.RestoreResult;
import com.aegisai.gateway.tokenization.TokenVault.TokenEntryMeta;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.Arrays;
import org.junit.jupiter.api.Test;

class TokenVaultTest {

    private static final class MutableClock extends Clock {
        private Instant instant;

        MutableClock(Instant initial) {
            this.instant = initial;
        }

        void advanceSeconds(long seconds) {
            this.instant = this.instant.plusSeconds(seconds);
        }

        @Override public ZoneId getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(ZoneId zone) { return this; }
        @Override public Instant instant() { return instant; }
    }

    private static byte[] randomKey() {
        byte[] key = new byte[32];
        new SecureRandom().nextBytes(key);
        return key;
    }

    @Test
    void encryptDecryptUsesUniqueNonceAndOpaqueRandomToken() {
        MutableClock clock = new MutableClock(Instant.parse("2026-12-19T10:00:00Z"));
        TokenVault vault = new TokenVault(randomKey(), 300, clock);

        TokenEntryMeta m1 = vault.store("req-1", 10L, EntityCategory.EMAIL, "a@example.in", "EMAIL_1");
        TokenEntryMeta m2 = vault.store("req-1", 10L, EntityCategory.EMAIL, "a@example.in", "EMAIL_2");

        assertNotEquals(m1.tokenId(), m2.tokenId());
        assertFalse(Arrays.equals(vault.getNonceForTest(m1.tokenId()), vault.getNonceForTest(m2.tokenId())));
        assertEquals(12, vault.getNonceForTest(m1.tokenId()).length); // 96-bit nonce

        RestoreResult r1 = vault.restore(m1.placeholder(), "req-1", 10L);
        assertTrue(r1.restored());
        assertEquals("a@example.in", r1.value());
        assertEquals("RESTORED", r1.status());
        assertFalse(r1.toString().contains("a@example.in"));
    }

    @Test
    void crossRequestCrossUserWrongCategoryAndForgedTokensAreRejected() {
        MutableClock clock = new MutableClock(Instant.parse("2026-12-19T10:00:00Z"));
        TokenVault vault = new TokenVault(randomKey(), 300, clock);

        TokenEntryMeta m = vault.store("req-1", 10L, EntityCategory.PAN, "ABCPK1234F", "PAN_1");

        RestoreResult wrongReq = vault.restore(m.placeholder(), "req-2", 10L);
        assertFalse(wrongReq.restored());
        assertNull(wrongReq.value());
        assertEquals("CROSS_REQUEST_REJECTED", wrongReq.status());

        RestoreResult wrongUser = vault.restore(m.placeholder(), "req-1", 99L);
        assertFalse(wrongUser.restored());
        assertEquals("CROSS_USER_REJECTED", wrongUser.status());

        String wrongCategory = m.placeholder().replace("<PAN_TOKEN_", "<EMAIL_TOKEN_");
        RestoreResult catMismatch = vault.restore(wrongCategory, "req-1", 10L);
        assertFalse(catMismatch.restored());
        assertEquals("CATEGORY_MISMATCH", catMismatch.status());

        RestoreResult forged = vault.restore("<PAN_TOKEN_FORGED0000000000000000>", "req-1", 10L);
        assertFalse(forged.restored());
        assertEquals("UNKNOWN_OR_EXPIRED_TOKEN", forged.status());
    }

    @Test
    void tamperedCiphertextFailsGcmAuthentication() {
        MutableClock clock = new MutableClock(Instant.parse("2026-12-19T10:00:00Z"));
        TokenVault vault = new TokenVault(randomKey(), 300, clock);

        TokenEntryMeta m = vault.store("req-1", 10L, EntityCategory.AADHAAR_LIKE, "4912 3456 7890", "AADHAAR_LIKE_1");
        vault.tamperCiphertextForTest(m.tokenId());

        RestoreResult res = vault.restore(m.placeholder(), "req-1", 10L);
        assertFalse(res.restored());
        assertNull(res.value());
        assertEquals("INTEGRITY_CHECK_FAILED", res.status());
    }

    @Test
    void ttlExpiryAndCleanupPreventLateRestoration() {
        MutableClock clock = new MutableClock(Instant.parse("2026-12-19T10:00:00Z"));
        TokenVault vault = new TokenVault(randomKey(), 300, clock);

        TokenEntryMeta m = vault.store("req-1", 10L, EntityCategory.EMAIL, "expire@example.in", "EMAIL_1");
        assertEquals(1, vault.activeEntryCount());

        clock.advanceSeconds(301);
        RestoreResult expired = vault.restore(m.placeholder(), "req-1", 10L);
        assertFalse(expired.restored());
        assertEquals("UNKNOWN_OR_EXPIRED_TOKEN", expired.status());
        assertEquals(0, vault.activeEntryCount());
    }
}
