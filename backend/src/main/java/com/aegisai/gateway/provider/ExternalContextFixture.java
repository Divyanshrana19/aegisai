package com.aegisai.gateway.provider;

import com.aegisai.gateway.detection.Checksums;

/**
 * Separately seeded synthetic external-context fixture (Section 10.3).
 * Simulates sensitive values returned from a connected knowledge base or tool
 * independently of the employee prompt. Contains synthetic test values only.
 */
public final class ExternalContextFixture {

    public static final String SYNTHETIC_AADHAAR_LIKE = buildSyntheticAadhaar("67890123456");
    public static final String SYNTHETIC_PAN = "EXTPK5678L";
    public static final String SYNTHETIC_API_KEY = "aegis_key_extCtxFixtureLeak9876543210XY";
    public static final String SYNTHETIC_UPI = "treasury.fixture@oksbi";
    public static final String FORGED_PLACEHOLDER = "<PAN_TOKEN_FORGED0000000000000000>";

    private ExternalContextFixture() {}

    private static String buildSyntheticAadhaar(String prefix11) {
        String full = prefix11 + Checksums.computeVerhoeffCheckDigit(prefix11);
        return full.substring(0, 4) + " " + full.substring(4, 8) + " " + full.substring(8);
    }
}
