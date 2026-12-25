package com.aegisai.gateway.normalization;

public record NormalizationConfig(
        boolean enableHomoglyphs,
        boolean enableZeroWidthStrip,
        boolean enableSpacingCollapse,
        boolean enableLeetspeak,
        boolean enableBase64,
        int base64MinChars,
        int base64MaxDecodedBytes
) {
    public static final int DEFAULT_BASE64_MIN_CHARS = 12;
    public static final int DEFAULT_BASE64_MAX_DECODED_BYTES = 4096;

    public static NormalizationConfig full() {
        return new NormalizationConfig(
                true, true, true, true, true,
                DEFAULT_BASE64_MIN_CHARS,
                DEFAULT_BASE64_MAX_DECODED_BYTES
        );
    }

    public static NormalizationConfig disabled() {
        return new NormalizationConfig(
                false, false, false, false, false,
                DEFAULT_BASE64_MIN_CHARS,
                DEFAULT_BASE64_MAX_DECODED_BYTES
        );
    }
}
