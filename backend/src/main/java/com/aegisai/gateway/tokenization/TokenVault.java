package com.aegisai.gateway.tokenization;

import com.aegisai.gateway.common.EntityCategory;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * Ephemeral in-memory AES-256-GCM token vault.
 * - Unique 96-bit CSPRNG nonce per encryption.
 * - AAD binds ciphertext to requestId, userId, and tokenId.
 * - Short TTL (default 5 min) with automatic expiry cleanup.
 * - Never persists original values or decrypted mappings to PostgreSQL or logs.
 *
 * Security qualification (Section 9.5): AES-GCM protects stored entries against
 * undetected tampering inside the vault, but does NOT make the gateway zero-knowledge.
 */
@Component
public class TokenVault {

    private static final Logger log = LoggerFactory.getLogger(TokenVault.class);
    private static final String CIPHER_ALGO = "AES/GCM/NoPadding";
    private static final int GCM_TAG_BITS = 128;
    private static final int NONCE_BYTES = 12; // 96-bit nonce
    private static final int TOKEN_RANDOM_BYTES = 16; // 128-bit CSPRNG entropy

    public static final Pattern PLACEHOLDER_PATTERN = Pattern.compile(
            "<([A-Z_]+)_TOKEN_([A-Za-z0-9_-]{16,64})>"
    );

    public record TokenEntryMeta(
            String placeholder,
            String tokenId,
            String displayOrdinal,
            EntityCategory category,
            Instant expiresAt
    ) {}

    public record RestoreResult(
            boolean restored,
            String placeholder,
            String value,
            String status,
            EntityCategory category
    ) {
        @Override
        public String toString() {
            return "RestoreResult[restored=" + restored + ", status=" + status + ", category=" + category + "]";
        }
    }

    private static final class VaultEntry {
        final String requestId;
        final long userId;
        final String tokenId;
        final String displayOrdinal;
        final EntityCategory category;
        final byte[] nonce;
        final byte[] ciphertext;
        final Instant expiresAt;

        VaultEntry(
                String requestId,
                long userId,
                String tokenId,
                String displayOrdinal,
                EntityCategory category,
                byte[] nonce,
                byte[] ciphertext,
                Instant expiresAt
        ) {
            this.requestId = requestId;
            this.userId = userId;
            this.tokenId = tokenId;
            this.displayOrdinal = displayOrdinal;
            this.category = category;
            this.nonce = nonce;
            this.ciphertext = ciphertext;
            this.expiresAt = expiresAt;
        }
    }

    private final SecretKey secretKey;
    private final String keySource;
    private final int ttlSeconds;
    private final Clock clock;
    private final SecureRandom secureRandom = new SecureRandom();
    private final ConcurrentHashMap<String, VaultEntry> entriesByTokenId = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, List<String>> tokenIdsByRequestId = new ConcurrentHashMap<>();

    @Autowired
    public TokenVault(
            @Value("${aegis.vault.key-base64:}") String keyBase64,
            @Value("${aegis.vault.ttl-seconds:300}") int ttlSeconds
    ) {
        this(resolveKey(keyBase64), keyBase64 != null && !keyBase64.isBlank() ? "CONFIGURED" : "EPHEMERAL_STARTUP", ttlSeconds, Clock.systemUTC());
    }

    public TokenVault(byte[] rawKey256Bit, int ttlSeconds, Clock clock) {
        this(validateKey(rawKey256Bit), "EXPLICIT", ttlSeconds, clock);
    }

    private TokenVault(SecretKey key, String keySource, int ttlSeconds, Clock clock) {
        if (ttlSeconds <= 0) {
            throw new IllegalArgumentException("Vault TTL must be positive");
        }
        this.secretKey = key;
        this.keySource = keySource;
        this.ttlSeconds = ttlSeconds;
        this.clock = clock;
        log.info("Initialized in-memory AES-256-GCM TokenVault [keySource={}, ttlSeconds={}]", keySource, ttlSeconds);
    }

    public String getKeySource() {
        return keySource;
    }

    public int getTtlSeconds() {
        return ttlSeconds;
    }

    public int activeEntryCount() {
        cleanupExpired();
        return entriesByTokenId.size();
    }

    public TokenEntryMeta store(
            String requestId,
            long userId,
            EntityCategory category,
            String plaintext,
            String displayOrdinal
    ) {
        cleanupExpired();
        String tokenId = generateTokenId();
        byte[] nonce = new byte[NONCE_BYTES];
        secureRandom.nextBytes(nonce);

        byte[] aad = buildAad(requestId, userId, tokenId);
        byte[] ciphertext = encrypt(plaintext.getBytes(StandardCharsets.UTF_8), nonce, aad);
        Instant expiresAt = clock.instant().plusSeconds(ttlSeconds);

        VaultEntry entry = new VaultEntry(requestId, userId, tokenId, displayOrdinal, category, nonce, ciphertext, expiresAt);
        entriesByTokenId.put(tokenId, entry);
        tokenIdsByRequestId.computeIfAbsent(requestId, k -> java.util.Collections.synchronizedList(new ArrayList<>())).add(tokenId);

        String placeholder = "<" + category.name() + "_TOKEN_" + tokenId + ">";
        return new TokenEntryMeta(placeholder, tokenId, displayOrdinal, category, expiresAt);
    }

    public RestoreResult restore(String placeholder, String requestId, long userId) {
        cleanupExpired();
        Matcher m = PLACEHOLDER_PATTERN.matcher(placeholder);
        if (!m.matches()) {
            return new RestoreResult(false, placeholder, null, "INVALID_PLACEHOLDER_FORMAT", null);
        }
        String claimedCategory = m.group(1);
        String tokenId = m.group(2);
        VaultEntry entry = entriesByTokenId.get(tokenId);
        if (entry == null) {
            return new RestoreResult(false, placeholder, null, "UNKNOWN_OR_EXPIRED_TOKEN", null);
        }
        if (clock.instant().isAfter(entry.expiresAt)) {
            entriesByTokenId.remove(tokenId);
            return new RestoreResult(false, placeholder, null, "EXPIRED_TOKEN", entry.category);
        }
        if (!entry.requestId.equals(requestId)) {
            return new RestoreResult(false, placeholder, null, "CROSS_REQUEST_REJECTED", entry.category);
        }
        if (entry.userId != userId) {
            return new RestoreResult(false, placeholder, null, "CROSS_USER_REJECTED", entry.category);
        }
        if (!entry.category.name().equals(claimedCategory)) {
            return new RestoreResult(false, placeholder, null, "CATEGORY_MISMATCH", entry.category);
        }
        try {
            byte[] aad = buildAad(requestId, userId, tokenId);
            byte[] plainBytes = decrypt(entry.ciphertext, entry.nonce, aad);
            return new RestoreResult(true, placeholder, new String(plainBytes, StandardCharsets.UTF_8), "RESTORED", entry.category);
        } catch (GeneralSecurityException ex) {
            return new RestoreResult(false, placeholder, null, "INTEGRITY_CHECK_FAILED", entry.category);
        }
    }

    /**
     * Used strictly in memory by the EgressGuard during the originating request.
     * Never persisted, logged, or returned over HTTP.
     */
    public List<String> getRequestOriginalsForEgressVerification(String requestId, long userId) {
        cleanupExpired();
        List<String> ids = tokenIdsByRequestId.get(requestId);
        if (ids == null || ids.isEmpty()) {
            return List.of();
        }
        List<String> originals = new ArrayList<>();
        synchronized (ids) {
            for (String tokenId : ids) {
                VaultEntry entry = entriesByTokenId.get(tokenId);
                if (entry == null || entry.userId != userId || clock.instant().isAfter(entry.expiresAt)) {
                    continue;
                }
                try {
                    byte[] plainBytes = decrypt(entry.ciphertext, entry.nonce, buildAad(requestId, userId, tokenId));
                    originals.add(new String(plainBytes, StandardCharsets.UTF_8));
                } catch (GeneralSecurityException ex) {
                    throw new IllegalStateException("Vault integrity failure during egress verification");
                }
            }
        }
        return originals;
    }

    public void purgeRequest(String requestId) {
        List<String> ids = tokenIdsByRequestId.remove(requestId);
        if (ids != null) {
            synchronized (ids) {
                for (String id : ids) {
                    entriesByTokenId.remove(id);
                }
            }
        }
    }

    public int cleanupExpired() {
        Instant now = clock.instant();
        int removed = 0;
        for (Map.Entry<String, VaultEntry> e : entriesByTokenId.entrySet()) {
            if (now.isAfter(e.getValue().expiresAt)) {
                if (entriesByTokenId.remove(e.getKey(), e.getValue())) {
                    removed++;
                }
            }
        }
        tokenIdsByRequestId.entrySet().removeIf(e -> {
            List<String> ids = e.getValue();
            synchronized (ids) {
                ids.removeIf(id -> !entriesByTokenId.containsKey(id));
                return ids.isEmpty();
            }
        });
        return removed;
    }

    /**
     * Package-private helper for unit testing AES-GCM tamper detection.
     */
    void tamperCiphertextForTest(String tokenId) {
        VaultEntry entry = entriesByTokenId.get(tokenId);
        if (entry != null && entry.ciphertext.length > 0) {
            entry.ciphertext[0] = (byte) (entry.ciphertext[0] ^ 0xFF);
        }
    }

    /**
     * Package-private helper for unit testing AAD binding on wrong request/user.
     */
    byte[] getNonceForTest(String tokenId) {
        VaultEntry entry = entriesByTokenId.get(tokenId);
        return entry == null ? null : entry.nonce.clone();
    }

    private String generateTokenId() {
        byte[] random = new byte[TOKEN_RANDOM_BYTES];
        secureRandom.nextBytes(random);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(random);
    }

    private byte[] buildAad(String requestId, long userId, String tokenId) {
        return (requestId + "|" + userId + "|" + tokenId).getBytes(StandardCharsets.UTF_8);
    }

    private byte[] encrypt(byte[] plaintext, byte[] nonce, byte[] aad) {
        try {
            Cipher cipher = Cipher.getInstance(CIPHER_ALGO);
            cipher.init(Cipher.ENCRYPT_MODE, secretKey, new GCMParameterSpec(GCM_TAG_BITS, nonce));
            cipher.updateAAD(aad);
            return cipher.doFinal(plaintext);
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("Token vault encryption failed", ex);
        }
    }

    private byte[] decrypt(byte[] ciphertext, byte[] nonce, byte[] aad) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance(CIPHER_ALGO);
        cipher.init(Cipher.DECRYPT_MODE, secretKey, new GCMParameterSpec(GCM_TAG_BITS, nonce));
        cipher.updateAAD(aad);
        return cipher.doFinal(ciphertext);
    }

    private static SecretKey resolveKey(String keyBase64) {
        if (keyBase64 == null || keyBase64.isBlank()) {
            byte[] ephemeral = new byte[32];
            new SecureRandom().nextBytes(ephemeral);
            return new SecretKeySpec(ephemeral, "AES");
        }
        byte[] decoded = Base64.getDecoder().decode(keyBase64.trim());
        return validateKey(decoded);
    }

    private static SecretKey validateKey(byte[] keyBytes) {
        if (keyBytes == null || keyBytes.length != 32) {
            throw new IllegalArgumentException("AES-256-GCM vault key must be exactly 32 bytes (256 bits)");
        }
        return new SecretKeySpec(keyBytes.clone(), "AES");
    }
}
