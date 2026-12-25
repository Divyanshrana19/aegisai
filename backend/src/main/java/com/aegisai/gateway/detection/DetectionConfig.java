package com.aegisai.gateway.detection;

public record DetectionConfig(
        boolean enableNormalization,
        boolean enableValidation,
        boolean enableEntropy,
        int entropyMinLength,
        double entropyMinBits,
        boolean enableRestrictedTerms
) {
    public static final int DEFAULT_ENTROPY_MIN_LENGTH = 20;
    public static final double DEFAULT_ENTROPY_MIN_BITS = 4.2;

    public static DetectionConfig fullEngine() {
        return new DetectionConfig(true, true, true, DEFAULT_ENTROPY_MIN_LENGTH, DEFAULT_ENTROPY_MIN_BITS, true);
    }

    public static DetectionConfig naiveRegexBaseline() {
        return new DetectionConfig(false, false, false, DEFAULT_ENTROPY_MIN_LENGTH, DEFAULT_ENTROPY_MIN_BITS, true);
    }

    public static DetectionConfig ablationNormalizationOff() {
        return new DetectionConfig(false, true, true, DEFAULT_ENTROPY_MIN_LENGTH, DEFAULT_ENTROPY_MIN_BITS, true);
    }

    public static DetectionConfig ablationValidationOff() {
        return new DetectionConfig(true, false, true, DEFAULT_ENTROPY_MIN_LENGTH, DEFAULT_ENTROPY_MIN_BITS, true);
    }
}
