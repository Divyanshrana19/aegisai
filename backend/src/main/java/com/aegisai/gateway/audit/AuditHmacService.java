package com.aegisai.gateway.audit;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HexFormat;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

/**
 * Computes optional keyed HMAC-SHA-256 prompt digests using a key kept strictly separate
 * from the AES-256-GCM TokenVault key (Section 11.1).
 */
@Service
public class AuditHmacService {

    private static final Logger log = LoggerFactory.getLogger(AuditHmacService.class);
    private static final String HMAC_ALGO = "HmacSHA256";

    private final SecretKeySpec keySpec;
    private final String keySource;

    @Autowired
    public AuditHmacService(@Value("${aegis.audit.hmac-key-base64:}") String keyBase64) {
        if (keyBase64 == null || keyBase64.isBlank()) {
            byte[] ephemeral = new byte[32];
            new SecureRandom().nextBytes(ephemeral);
            this.keySpec = new SecretKeySpec(ephemeral, HMAC_ALGO);
            this.keySource = "EPHEMERAL_STARTUP";
        } else {
            byte[] decoded = Base64.getDecoder().decode(keyBase64.trim());
            if (decoded.length < 32) {
                throw new IllegalArgumentException("Audit HMAC key must be at least 256 bits (32 bytes)");
            }
            this.keySpec = new SecretKeySpec(decoded, HMAC_ALGO);
            this.keySource = "CONFIGURED";
        }
        log.info("Initialized AuditHmacService [keySource={}]", this.keySource);
    }

    public AuditHmacService(byte[] keyBytes) {
        if (keyBytes == null || keyBytes.length < 32) {
            throw new IllegalArgumentException("Audit HMAC key must be at least 256 bits (32 bytes)");
        }
        this.keySpec = new SecretKeySpec(keyBytes.clone(), HMAC_ALGO);
        this.keySource = "EXPLICIT";
    }

    public String getKeySource() {
        return keySource;
    }

    public String computeDigestHex(String input) {
        try {
            Mac mac = Mac.getInstance(HMAC_ALGO);
            mac.init(keySpec);
            byte[] digest = mac.doFinal((input == null ? "" : input).getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("Failed to compute HMAC-SHA-256 audit digest", ex);
        }
    }
}
