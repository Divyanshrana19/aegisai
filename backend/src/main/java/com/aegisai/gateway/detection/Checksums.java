package com.aegisai.gateway.detection;

/**
 * Deterministic checksum validators for format verification only.
 * Passing a checksum does NOT prove issuance, ownership, active status, or identity.
 */
public final class Checksums {

    private static final int[][] VERHOEFF_D = {
            {0, 1, 2, 3, 4, 5, 6, 7, 8, 9},
            {1, 2, 3, 4, 0, 6, 7, 8, 9, 5},
            {2, 3, 4, 0, 1, 7, 8, 9, 5, 6},
            {3, 4, 0, 1, 2, 8, 9, 5, 6, 7},
            {4, 0, 1, 2, 3, 9, 5, 6, 7, 8},
            {5, 9, 8, 7, 6, 0, 4, 3, 2, 1},
            {6, 5, 9, 8, 7, 1, 0, 4, 3, 2},
            {7, 6, 5, 9, 8, 2, 1, 0, 4, 3},
            {8, 7, 6, 5, 9, 3, 2, 1, 0, 4},
            {9, 8, 7, 6, 5, 4, 3, 2, 1, 0}
    };

    private static final int[][] VERHOEFF_P = {
            {0, 1, 2, 3, 4, 5, 6, 7, 8, 9},
            {1, 5, 7, 6, 2, 8, 3, 0, 9, 4},
            {5, 8, 0, 3, 7, 9, 6, 1, 4, 2},
            {8, 9, 1, 6, 0, 4, 3, 5, 2, 7},
            {9, 4, 5, 3, 1, 2, 6, 8, 7, 0},
            {4, 2, 8, 6, 5, 7, 3, 9, 0, 1},
            {2, 7, 9, 3, 8, 0, 6, 4, 1, 5},
            {7, 0, 4, 6, 9, 1, 3, 2, 5, 8}
    };

    private static final int[] VERHOEFF_INV = {0, 4, 3, 2, 1, 5, 6, 7, 8, 9};

    private Checksums() {}

    public static boolean isValidVerhoeff(String digits) {
        if (digits == null || digits.isEmpty()) {
            return false;
        }
        int c = 0;
        int len = digits.length();
        for (int i = 0; i < len; i++) {
            char ch = digits.charAt(len - 1 - i);
            if (ch < '0' || ch > '9') {
                return false;
            }
            c = VERHOEFF_D[c][VERHOEFF_P[i % 8][ch - '0']];
        }
        return c == 0;
    }

    public static char computeVerhoeffCheckDigit(String prefixDigits) {
        if (prefixDigits == null || prefixDigits.isEmpty()) {
            throw new IllegalArgumentException("Prefix digits must not be empty");
        }
        int c = 0;
        int len = prefixDigits.length();
        for (int i = 0; i < len; i++) {
            char ch = prefixDigits.charAt(len - 1 - i);
            if (ch < '0' || ch > '9') {
                throw new IllegalArgumentException("Prefix must contain ASCII digits only");
            }
            c = VERHOEFF_D[c][VERHOEFF_P[(i + 1) % 8][ch - '0']];
        }
        return (char) ('0' + VERHOEFF_INV[c]);
    }

    public static boolean isValidLuhn(String digits) {
        if (digits == null || digits.length() < 13 || digits.length() > 19) {
            return false;
        }
        int sum = 0;
        boolean doubleDigit = false;
        for (int i = digits.length() - 1; i >= 0; i--) {
            char ch = digits.charAt(i);
            if (ch < '0' || ch > '9') {
                return false;
            }
            int d = ch - '0';
            if (doubleDigit) {
                d *= 2;
                if (d > 9) {
                    d -= 9;
                }
            }
            sum += d;
            doubleDigit = !doubleDigit;
        }
        return sum % 10 == 0;
    }

    public static char computeLuhnCheckDigit(String prefixDigits) {
        if (prefixDigits == null || prefixDigits.isEmpty()) {
            throw new IllegalArgumentException("Prefix digits must not be empty");
        }
        int sum = 0;
        boolean doubleDigit = true;
        for (int i = prefixDigits.length() - 1; i >= 0; i--) {
            char ch = prefixDigits.charAt(i);
            if (ch < '0' || ch > '9') {
                throw new IllegalArgumentException("Prefix must contain ASCII digits only");
            }
            int d = ch - '0';
            if (doubleDigit) {
                d *= 2;
                if (d > 9) {
                    d -= 9;
                }
            }
            sum += d;
            doubleDigit = !doubleDigit;
        }
        return (char) ('0' + ((10 - (sum % 10)) % 10));
    }

    public static double shannonEntropy(String token) {
        if (token == null || token.isEmpty()) {
            return 0.0;
        }
        int[] freq = new int[128];
        int len = token.length();
        java.util.Map<Character, Integer> overflow = null;
        for (int i = 0; i < len; i++) {
            char c = token.charAt(i);
            if (c < 128) {
                freq[c]++;
            } else {
                if (overflow == null) {
                    overflow = new java.util.HashMap<>();
                }
                overflow.merge(c, 1, Integer::sum);
            }
        }
        double entropy = 0.0;
        double dLen = len;
        for (int count : freq) {
            if (count > 0) {
                double p = count / dLen;
                entropy -= p * (Math.log(p) / Math.log(2));
            }
        }
        if (overflow != null) {
            for (int count : overflow.values()) {
                double p = count / dLen;
                entropy -= p * (Math.log(p) / Math.log(2));
            }
        }
        return entropy;
    }

    public static String stripSeparators(String s) {
        StringBuilder sb = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c != ' ' && c != '-' && c != '\t') {
                sb.append(c);
            }
        }
        return sb.toString();
    }
}
