package com.aegisai.gateway.detection;

import com.aegisai.gateway.common.EntityCategory;
import com.aegisai.gateway.normalization.NormalizedText.MappedView;
import com.aegisai.gateway.policy.TermMatchMode;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Deterministic Java pattern recognisers for supported Indian-context identifiers,
 * contact details, common credential formats, entropy heuristic, and restricted terms.
 * Does NOT perform arbitrary PERSON/NER detection.
 */
final class PatternDetectors {

    private static final Pattern AADHAAR_STRICT = Pattern.compile("(?<![A-Za-z0-9])([2-9]\\d{11})(?![A-Za-z0-9])");
    private static final Pattern AADHAAR_SPACED = Pattern.compile(
            "(?<![A-Za-z0-9])([2-9](?:[ -]?\\d){11})(?![A-Za-z0-9])"
    );
    private static final Pattern AADHAAR_SPACED_UNVALIDATED = Pattern.compile(
            "(?<![A-Za-z0-9])(\\d(?:[ -]?\\d){11})(?![A-Za-z0-9])"
    );
    private static final Pattern AADHAAR_NAIVE = Pattern.compile("(?<![A-Za-z0-9])(\\d{4}[ -]?\\d{4}[ -]?\\d{4})(?![A-Za-z0-9])");

    private static final Pattern PAN_STRICT = Pattern.compile("(?<![A-Za-z0-9])([A-Z]{5}\\d{4}[A-Z])(?![A-Za-z0-9])");
    private static final Pattern PAN_SPACED = Pattern.compile(
            "(?i)(?<![A-Za-z0-9])([A-Z](?:[ -]?[A-Z]){4}(?:[ -]?\\d){4}[ -]?[A-Z])(?![A-Za-z0-9])"
    );
    private static final Pattern PAN_NAIVE = Pattern.compile("(?i)(?<![A-Za-z0-9])([A-Z]{5}\\d{4}[A-Z])(?![A-Za-z0-9])");
    private static final String PAN_VALID_4TH = "ABCFGHLJPT";

    private static final Pattern CARD_COMPACT = Pattern.compile("(?<![A-Za-z0-9])(\\d{13,19})(?![A-Za-z0-9])");
    private static final Pattern CARD_SPACED = Pattern.compile(
            "(?<![A-Za-z0-9])(\\d{4}[ -]?\\d{4}[ -]?\\d{4}[ -]?\\d{4}|\\d{4}[ -]?\\d{6}[ -]?\\d{5}|\\d{4}[ -]?\\d{4}[ -]?\\d{4}[ -]?\\d{1,3}|\\d{13,19})(?![A-Za-z0-9])"
    );

    private static final Pattern MOBILE_STRICT = Pattern.compile(
            "(?<![A-Za-z0-9])((?:\\+91[ -]?|91[ -]?|0)?[6-9]\\d{9})(?![A-Za-z0-9])"
    );
    private static final Pattern MOBILE_SPACED = Pattern.compile(
            "(?<![A-Za-z0-9])((?:\\+91[ -]?|91[ -]?|0)?[6-9]\\d{4}[ -]?\\d{5}|(?:\\+91[ -]?|91[ -]?|0)?[6-9]\\d{2}[ -]?\\d{3}[ -]?\\d{4}|(?:\\+91[ -]?|91[ -]?|0)?[6-9]\\d{9})(?![A-Za-z0-9])"
    );
    private static final Pattern MOBILE_NAIVE = Pattern.compile(
            "(?<![A-Za-z0-9])((?:\\+91[ -]?|0)?\\d{10})(?![A-Za-z0-9])"
    );

    private static final Pattern EMAIL_PATTERN = Pattern.compile(
            "(?<![A-Za-z0-9._%+-])([A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190}\\.[A-Za-z]{2,24})(?![A-Za-z0-9]|[.-][A-Za-z0-9])"
    );

    private static final Pattern IFSC_STRICT = Pattern.compile("(?<![A-Za-z0-9])([A-Z]{4}0[A-Z0-9]{6})(?![A-Za-z0-9])");
    private static final Pattern IFSC_SPACED = Pattern.compile(
            "(?i)(?<![A-Za-z0-9])([A-Z]{4}[ -]?0[ -]?[A-Z0-9]{6})(?![A-Za-z0-9])"
    );
    private static final Pattern IFSC_NAIVE = Pattern.compile("(?i)(?<![A-Za-z0-9])([A-Z]{4}\\d[A-Z0-9]{6})(?![A-Za-z0-9])");

    private static final Pattern UPI_PATTERN = Pattern.compile(
            "(?<![A-Za-z0-9._%+-])([A-Za-z0-9][A-Za-z0-9._-]{1,63}@[A-Za-z][A-Za-z0-9]{1,31})(?![A-Za-z0-9.])"
    );
    private static final Set<String> KNOWN_UPI_HANDLES = Set.of(
            "upi", "ybl", "ibl", "axl", "okaxis", "okhdfcbank", "okicici", "oksbi",
            "paytm", "apl", "fbl", "sbi", "hdfcbank", "icici", "axisbank", "kotak",
            "pnb", "boi", "barodampay", "jupiteraxis", "slice", "cred", "freecharge",
            "airtel", "jio", "indus", "idfc", "rbl", "yesbank", "unionbank", "cnrb",
            "federal", "hsbc", "citi", "sc", "waaxis", "wahdfcbank", "waicici", "wasbi",
            "naviaxis", "pingpay", "postbank", "fam", "ptsbi", "pthdfc", "pticici", "ptaxis",
            "yapl", "rapl", "ikwik", "hdfc", "mahb", "indianbank", "ubi", "cbin", "dbs",
            "axisb", "icicipay", "kotakbank", "okbizaxis", "okbizicici", "okbizsbi", "okbizhdfc"
    );

    private static final List<Pattern> API_CREDENTIAL_PATTERNS = List.of(
            Pattern.compile("(?<![A-Za-z0-9_-])(sk-proj-[A-Za-z0-9_-]{20,120})(?![A-Za-z0-9_-])"),
            Pattern.compile("(?<![A-Za-z0-9_-])(sk-(?:live|test|ant|svcacct)?-?[A-Za-z0-9_-]{20,120})(?![A-Za-z0-9_-])"),
            Pattern.compile("(?<![A-Za-z0-9_-])(rk_live_[A-Za-z0-9]{16,80})(?![A-Za-z0-9_-])"),
            Pattern.compile("(?<![A-Za-z0-9_-])(AKIA[0-9A-Z]{16})(?![A-Za-z0-9_-])"),
            Pattern.compile("(?<![A-Za-z0-9_-])(gh[pousr]_[A-Za-z0-9]{20,80})(?![A-Za-z0-9_-])"),
            Pattern.compile("(?<![A-Za-z0-9_-])(AIza[0-9A-Za-z_-]{30,60})(?![A-Za-z0-9_-])"),
            Pattern.compile("(?<![A-Za-z0-9_-])(xox[baprs]-[0-9A-Za-z-]{10,80})(?![A-Za-z0-9_-])"),
            Pattern.compile("(?<![A-Za-z0-9_-])(aegis_key_[A-Za-z0-9_-]{16,80})(?![A-Za-z0-9_-])"),
            Pattern.compile("(?i)(?<![A-Za-z0-9])(Bearer\\s+[A-Za-z0-9._~+/=-]{20,512})(?![A-Za-z0-9._~+/=-])")
    );

    private static final Pattern JWT_PATTERN = Pattern.compile(
            "(?<![A-Za-z0-9_-])(eyJ[A-Za-z0-9_-]{8,512}\\.[A-Za-z0-9_-]{8,2048}\\.[A-Za-z0-9_-]{8,512})(?![A-Za-z0-9_-])"
    );

    private static final Pattern PRIVATE_KEY_BLOCK = Pattern.compile(
            "-----BEGIN (?:[A-Z0-9 ]{1,32} )?PRIVATE KEY-----[\\s\\S]{0,4096}?-----END (?:[A-Z0-9 ]{1,32} )?PRIVATE KEY-----"
    );
    private static final Pattern PRIVATE_KEY_HEADER = Pattern.compile(
            "-----BEGIN (?:[A-Z0-9 ]{1,32} )?PRIVATE KEY-----"
    );

    private static final Pattern ENTROPY_TOKEN = Pattern.compile(
            "(?<![A-Za-z0-9!#$%^&*_+~=?:/-])([A-Za-z0-9!#$%^&*_+~=?/-]{20,128})(?![A-Za-z0-9!#$%^&*_+~=?:/-])"
    );
    private static final Pattern UUID_PATTERN = Pattern.compile(
            "^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
    );
    private static final Pattern DIGITS_ONLY = Pattern.compile("^\\d+$");
    private static final Pattern HEX_ONLY = Pattern.compile("^[0-9a-fA-F]+$");

    private PatternDetectors() {}

    static void detectAllStructured(
            String original,
            MappedView view,
            DetectionConfig config,
            String sourceView,
            Integer fixedStart,
            Integer fixedEnd,
            String fixedEvidence,
            List<Detection> out
    ) {
        String text = view.text();
        boolean useFixed = fixedStart != null && fixedEnd != null;

        // 1. Private key (highest sensitivity)
        detectPrivateKey(original, view, text, sourceView, useFixed, fixedStart, fixedEnd, fixedEvidence, out);
        // 2. JWT
        detectJwt(original, view, text, config, sourceView, useFixed, fixedStart, fixedEnd, fixedEvidence, out);
        // 3. API credentials
        detectApiCredentials(original, view, text, sourceView, useFixed, fixedStart, fixedEnd, fixedEvidence, out);
        // 4. Payment card
        detectPaymentCard(original, view, text, config, sourceView, useFixed, fixedStart, fixedEnd, fixedEvidence, out);
        // 5. Aadhaar-like
        detectAadhaar(original, view, text, config, sourceView, useFixed, fixedStart, fixedEnd, fixedEvidence, out);
        // 6. PAN
        detectPan(original, view, text, config, sourceView, useFixed, fixedStart, fixedEnd, fixedEvidence, out);
        // 7. IFSC
        detectIfsc(original, view, text, config, sourceView, useFixed, fixedStart, fixedEnd, fixedEvidence, out);
        // 8. Email
        detectEmail(original, view, text, config, sourceView, useFixed, fixedStart, fixedEnd, fixedEvidence, out);
        // 9. UPI ID
        detectUpi(original, view, text, config, sourceView, useFixed, fixedStart, fixedEnd, fixedEvidence, out);
        // 10. Indian mobile
        detectMobile(original, view, text, config, sourceView, useFixed, fixedStart, fixedEnd, fixedEvidence, out);
        // 11. High-entropy heuristic (skip on raw Base64 encoded outer text; evaluate only direct text)
        if (config.enableEntropy() && !useFixed) {
            detectHighEntropy(original, view, text, config, sourceView, out);
        }
    }

    private static void detectPrivateKey(
            String original, MappedView view, String text, String sourceView,
            boolean useFixed, Integer fixedStart, Integer fixedEnd, String fixedEvidence,
            List<Detection> out
    ) {
        Matcher block = PRIVATE_KEY_BLOCK.matcher(text);
        boolean foundBlock = false;
        while (block.find()) {
            foundBlock = true;
            addDetection(original, view, EntityCategory.PRIVATE_KEY, block.start(), block.end(),
                    "PEM_BLOCK_VALIDATED", 0.99, sourceView, useFixed, fixedStart, fixedEnd, fixedEvidence, null,
                    "PEM private key block", out);
        }
        if (!foundBlock) {
            Matcher hdr = PRIVATE_KEY_HEADER.matcher(text);
            while (hdr.find()) {
                addDetection(original, view, EntityCategory.PRIVATE_KEY, hdr.start(), hdr.end(),
                        "PEM_HEADER_MARKER", 0.95, sourceView, useFixed, fixedStart, fixedEnd, fixedEvidence, null,
                        "PEM private key header marker", out);
            }
        }
    }

    private static void detectJwt(
            String original, MappedView view, String text, DetectionConfig config, String sourceView,
            boolean useFixed, Integer fixedStart, Integer fixedEnd, String fixedEvidence,
            List<Detection> out
    ) {
        Matcher m = JWT_PATTERN.matcher(text);
        while (m.find()) {
            String candidate = m.group(1);
            String status = "FORMAT_MATCH";
            double conf = 0.78;
            if (config.enableValidation()) {
                if (!hasValidJwtHeader(candidate)) {
                    continue;
                }
                status = "HEADER_JSON_VALIDATED";
                conf = 0.95;
            }
            addDetection(original, view, EntityCategory.JWT, m.start(1), m.end(1),
                    status, conf, sourceView, useFixed, fixedStart, fixedEnd, fixedEvidence, null,
                    "Three-segment JWT structure (claims not decoded or trusted)", out);
        }
    }

    private static boolean hasValidJwtHeader(String token) {
        int firstDot = token.indexOf('.');
        if (firstDot <= 0) return false;
        String headerB64 = token.substring(0, firstDot);
        try {
            byte[] decoded = Base64.getUrlDecoder().decode(headerB64);
            String headerJson = new String(decoded, StandardCharsets.UTF_8).trim();
            return headerJson.startsWith("{") && headerJson.endsWith("}")
                    && (headerJson.contains("\"alg\"") || headerJson.contains("\"typ\""));
        } catch (IllegalArgumentException ex) {
            return false;
        }
    }

    private static void detectApiCredentials(
            String original, MappedView view, String text, String sourceView,
            boolean useFixed, Integer fixedStart, Integer fixedEnd, String fixedEvidence,
            List<Detection> out
    ) {
        for (Pattern p : API_CREDENTIAL_PATTERNS) {
            Matcher m = p.matcher(text);
            while (m.find()) {
                addDetection(original, view, EntityCategory.API_CREDENTIAL, m.start(1), m.end(1),
                        "FORMAT_MATCH", 0.96, sourceView, useFixed, fixedStart, fixedEnd, fixedEvidence, null,
                        "Supported credential/token format", out);
            }
        }
    }

    private static void detectPaymentCard(
            String original, MappedView view, String text, DetectionConfig config, String sourceView,
            boolean useFixed, Integer fixedStart, Integer fixedEnd, String fixedEvidence,
            List<Detection> out
    ) {
        Pattern p = config.enableNormalization() ? CARD_SPACED : CARD_COMPACT;
        Matcher m = p.matcher(text);
        while (m.find()) {
            String raw = m.group(1);
            String digits = Checksums.stripSeparators(raw);
            if (digits.length() < 13 || digits.length() > 19) {
                continue;
            }
            if (!digits.chars().allMatch(c -> c >= '0' && c <= '9')) {
                continue;
            }
            // Reject when sandwiched by another separator-digit sequence (e.g., longer numeric code)
            if (isExtendedBySeparatorAndDigit(text, m.start(1), m.end(1))) {
                continue;
            }
            String status = "FORMAT_ONLY";
            double conf = 0.65;
            if (config.enableValidation()) {
                if (!Checksums.isValidLuhn(digits)) {
                    continue;
                }
                status = "LUHN_VALID";
                conf = 0.95;
            }
            addDetection(original, view, EntityCategory.PAYMENT_CARD, m.start(1), m.end(1),
                    status, conf, sourceView, useFixed, fixedStart, fixedEnd, fixedEvidence, null,
                    "Payment card pattern (" + (config.enableValidation() ? "Luhn verified" : "unvalidated") + ")", out);
        }
    }

    private static void detectAadhaar(
            String original, MappedView view, String text, DetectionConfig config, String sourceView,
            boolean useFixed, Integer fixedStart, Integer fixedEnd, String fixedEvidence,
            List<Detection> out
    ) {
        Pattern p;
        if (config.enableNormalization()) {
            p = config.enableValidation() ? AADHAAR_SPACED : AADHAAR_SPACED_UNVALIDATED;
        } else if (config.enableValidation()) {
            p = AADHAAR_STRICT;
        } else {
            p = AADHAAR_NAIVE;
        }
        Matcher m = p.matcher(text);
        while (m.find()) {
            String raw = m.group(1);
            String digits = Checksums.stripSeparators(raw);
            if (digits.length() != 12 || !digits.chars().allMatch(c -> c >= '0' && c <= '9')) {
                continue;
            }
            if (isExtendedBySeparatorAndDigit(text, m.start(1), m.end(1))) {
                continue;
            }
            String status = "FORMAT_ONLY";
            double conf = 0.55;
            if (config.enableValidation()) {
                char first = digits.charAt(0);
                if (first < '2' || first > '9' || !Checksums.isValidVerhoeff(digits)) {
                    continue;
                }
                status = "VERHOEFF_VALID";
                conf = 0.95;
            }
            addDetection(original, view, EntityCategory.AADHAAR_LIKE, m.start(1), m.end(1),
                    status, conf, sourceView, useFixed, fixedStart, fixedEnd, fixedEvidence, null,
                    "Aadhaar-like 12-digit format (" + (config.enableValidation() ? "Verhoeff valid; not identity proof" : "unvalidated") + ")", out);
        }
    }

    private static void detectPan(
            String original, MappedView view, String text, DetectionConfig config, String sourceView,
            boolean useFixed, Integer fixedStart, Integer fixedEnd, String fixedEvidence,
            List<Detection> out
    ) {
        Pattern p;
        if (config.enableNormalization()) {
            p = PAN_SPACED;
        } else if (config.enableValidation()) {
            p = PAN_STRICT;
        } else {
            p = PAN_NAIVE;
        }
        Matcher m = p.matcher(text);
        while (m.find()) {
            String compact = Checksums.stripSeparators(m.group(1)).toUpperCase(Locale.ROOT);
            if (compact.length() != 10) {
                continue;
            }
            String status = "FORMAT_ONLY";
            double conf = 0.65;
            if (config.enableValidation()) {
                if (PAN_VALID_4TH.indexOf(compact.charAt(3)) < 0) {
                    continue;
                }
                status = "PAN_FORMAT_VALID";
                conf = 0.92;
            }
            addDetection(original, view, EntityCategory.PAN, m.start(1), m.end(1),
                    status, conf, sourceView, useFixed, fixedStart, fixedEnd, fixedEvidence, null,
                    "Indian PAN-like format match", out);
        }
    }

    private static void detectIfsc(
            String original, MappedView view, String text, DetectionConfig config, String sourceView,
            boolean useFixed, Integer fixedStart, Integer fixedEnd, String fixedEvidence,
            List<Detection> out
    ) {
        Pattern p;
        if (config.enableNormalization()) {
            p = IFSC_SPACED;
        } else if (config.enableValidation()) {
            p = IFSC_STRICT;
        } else {
            p = IFSC_NAIVE;
        }
        Matcher m = p.matcher(text);
        while (m.find()) {
            String compact = Checksums.stripSeparators(m.group(1)).toUpperCase(Locale.ROOT);
            if (compact.length() != 11) {
                continue;
            }
            String status = "FORMAT_ONLY";
            double conf = 0.65;
            if (config.enableValidation()) {
                if (compact.charAt(4) != '0') {
                    continue;
                }
                status = "IFSC_FORMAT_VALID";
                conf = 0.90;
            }
            addDetection(original, view, EntityCategory.IFSC, m.start(1), m.end(1),
                    status, conf, sourceView, useFixed, fixedStart, fixedEnd, fixedEvidence, null,
                    "IFSC format match (not bank-directory verified)", out);
        }
    }

    private static void detectEmail(
            String original, MappedView view, String text, DetectionConfig config, String sourceView,
            boolean useFixed, Integer fixedStart, Integer fixedEnd, String fixedEvidence,
            List<Detection> out
    ) {
        Matcher m = EMAIL_PATTERN.matcher(text);
        while (m.find()) {
            String email = m.group(1);
            String status = "FORMAT_ONLY";
            double conf = 0.80;
            if (config.enableValidation()) {
                if (!isValidSimpleEmail(email)) {
                    continue;
                }
                status = "EMAIL_FORMAT_VALID";
                conf = 0.93;
            }
            addDetection(original, view, EntityCategory.EMAIL, m.start(1), m.end(1),
                    status, conf, sourceView, useFixed, fixedStart, fixedEnd, fixedEvidence, null,
                    "Simplified email address recogniser", out);
        }
    }

    private static boolean isValidSimpleEmail(String email) {
        int at = email.indexOf('@');
        if (at <= 0 || at != email.lastIndexOf('@')) return false;
        String local = email.substring(0, at);
        String domain = email.substring(at + 1);
        if (local.startsWith(".") || local.endsWith(".") || local.contains("..")) return false;
        if (domain.startsWith(".") || domain.endsWith(".") || domain.contains("..")) return false;
        String[] labels = domain.split("\\.");
        if (labels.length < 2) return false;
        for (String label : labels) {
            if (label.isEmpty() || label.startsWith("-") || label.endsWith("-")) return false;
        }
        return true;
    }

    private static void detectUpi(
            String original, MappedView view, String text, DetectionConfig config, String sourceView,
            boolean useFixed, Integer fixedStart, Integer fixedEnd, String fixedEvidence,
            List<Detection> out
    ) {
        Matcher m = UPI_PATTERN.matcher(text);
        while (m.find()) {
            String candidate = m.group(1);
            int at = candidate.indexOf('@');
            if (at <= 0) continue;
            String handle = candidate.substring(at + 1).toLowerCase(Locale.ROOT);
            String status = "FORMAT_ONLY";
            double conf = 0.55;
            if (config.enableValidation()) {
                if (!KNOWN_UPI_HANDLES.contains(handle)) {
                    continue;
                }
                status = "UPI_HANDLE_VALID";
                conf = 0.91;
            }
            addDetection(original, view, EntityCategory.UPI_ID, m.start(1), m.end(1),
                    status, conf, sourceView, useFixed, fixedStart, fixedEnd, fixedEvidence, null,
                    "UPI virtual payment address pattern", out);
        }
    }

    private static void detectMobile(
            String original, MappedView view, String text, DetectionConfig config, String sourceView,
            boolean useFixed, Integer fixedStart, Integer fixedEnd, String fixedEvidence,
            List<Detection> out
    ) {
        Pattern p;
        if (config.enableNormalization()) {
            p = MOBILE_SPACED;
        } else if (config.enableValidation()) {
            p = MOBILE_STRICT;
        } else {
            p = MOBILE_NAIVE;
        }
        Matcher m = p.matcher(text);
        while (m.find()) {
            if (isExtendedBySeparatorAndDigit(text, m.start(1), m.end(1))) {
                continue;
            }
            String digits = Checksums.stripSeparators(m.group(1)).replace("+", "");
            if (digits.startsWith("91") && digits.length() == 12) {
                digits = digits.substring(2);
            } else if (digits.startsWith("0") && digits.length() == 11) {
                digits = digits.substring(1);
            }
            if (digits.length() != 10) {
                continue;
            }
            String status = "FORMAT_ONLY";
            double conf = 0.60;
            if (config.enableValidation()) {
                char first = digits.charAt(0);
                if (first < '6' || first > '9') {
                    continue;
                }
                // Reject obvious repetitive dummy numbers like 0000000000 or 9999999999? Keep 9999999999 only if needed,
                // wait: avoid false positives on repeated-digit placeholders like 9999999999 only if single unique digit
                if (digits.chars().distinct().count() == 1) {
                    continue;
                }
                status = "MOBILE_FORMAT_VALID";
                conf = 0.88;
            }
            addDetection(original, view, EntityCategory.INDIAN_MOBILE, m.start(1), m.end(1),
                    status, conf, sourceView, useFixed, fixedStart, fixedEnd, fixedEvidence, null,
                    "Normalised Indian 10-digit mobile number pattern", out);
        }
    }

    private static void detectHighEntropy(
            String original, MappedView view, String text, DetectionConfig config, String sourceView,
            List<Detection> out
    ) {
        Matcher m = ENTROPY_TOKEN.matcher(text);
        while (m.find()) {
            String tok = m.group(1);
            if (tok.length() < config.entropyMinLength()) {
                continue;
            }
            // Skip URLs, paths, UUIDs, pure digits, or tokens with too few character classes
            if (tok.contains("://") || tok.startsWith("/") || tok.contains(".com/") || tok.contains(".org/")
                    || tok.contains(".gov.in/") || UUID_PATTERN.matcher(tok).matches()
                    || DIGITS_ONLY.matcher(tok).matches()) {
                continue;
            }
            // Skip obvious ordinary snake/kebab identifiers or pure alphabetic camelCase words unless entropy is very high
            int classes = characterClassCount(tok);
            if (classes < 2) {
                continue;
            }
            if (HEX_ONLY.matcher(tok).matches() && tok.length() < 32) {
                continue;
            }
            double entropy = Checksums.shannonEntropy(tok);
            if (entropy > config.entropyMinBits()) {
                String status = String.format(Locale.ROOT, "ENTROPY_%.2f", entropy);
                addDetection(original, view, EntityCategory.HIGH_ENTROPY_CANDIDATE, m.start(1), m.end(1),
                        status, Math.min(0.82, 0.50 + (entropy - config.entropyMinBits()) * 0.25),
                        sourceView, false, null, null, null, null,
                        "Heuristic Shannon entropy candidate (len >= " + config.entropyMinLength()
                                + ", H > " + config.entropyMinBits() + " bits/char; not proof of secret)", out);
            }
        }
    }

    static void detectRestrictedTerms(
            String original,
            MappedView view,
            List<RestrictedTermRule> rules,
            String sourceView,
            Integer fixedStart,
            Integer fixedEnd,
            String fixedEvidence,
            List<Detection> out
    ) {
        if (rules == null || rules.isEmpty()) {
            return;
        }
        String text = view.text();
        boolean useFixed = fixedStart != null && fixedEnd != null;

        for (RestrictedTermRule rule : rules) {
            if (!rule.enabled() || rule.term() == null || rule.term().isBlank()) {
                continue;
            }
            String patternStr = buildTermRegex(rule.term().trim(), rule.matchMode());
            Pattern p = Pattern.compile(patternStr, Pattern.CASE_INSENSITIVE | Pattern.UNICODE_CASE);
            Matcher m = p.matcher(text);
            while (m.find()) {
                addDetection(original, view, EntityCategory.RESTRICTED_TERM, m.start(), m.end(),
                        "TERM_" + rule.matchMode().name(), 0.94,
                        sourceView, useFixed, fixedStart, fixedEnd, fixedEvidence, rule.action(),
                        "Restricted term rule (" + rule.matchMode().name() + "): " + rule.description(), out);
            }
        }
    }

    private static String buildTermRegex(String term, TermMatchMode mode) {
        String[] parts = term.split("\\s+");
        StringBuilder sb = new StringBuilder();
        if (mode == TermMatchMode.EXACT || mode == TermMatchMode.PHRASE) {
            sb.append("(?<![A-Za-z0-9])");
        }
        for (int i = 0; i < parts.length; i++) {
            if (i > 0) {
                sb.append("\\s+");
            }
            sb.append(Pattern.quote(parts[i]));
        }
        if (mode == TermMatchMode.EXACT || mode == TermMatchMode.PHRASE) {
            sb.append("(?![A-Za-z0-9])");
        }
        return sb.toString();
    }

    private static boolean isExtendedBySeparatorAndDigit(String text, int start, int end) {
        if (start >= 2) {
            char prev = text.charAt(start - 1);
            char prev2 = text.charAt(start - 2);
            if ((prev == ' ' || prev == '-') && prev2 >= '0' && prev2 <= '9') {
                // Only treat as extended if the adjacent run is a 4-digit card-like group
                int run = countDigitsBackward(text, start - 2);
                if (run >= 3) {
                    return true;
                }
            }
        }
        if (end + 1 < text.length()) {
            char next = text.charAt(end);
            char next2 = text.charAt(end + 1);
            if ((next == ' ' || next == '-') && next2 >= '0' && next2 <= '9') {
                int run = countDigitsForward(text, end + 1);
                if (run >= 3) {
                    return true;
                }
            }
        }
        return false;
    }

    private static int countDigitsBackward(String text, int fromInclusive) {
        int count = 0;
        for (int i = fromInclusive; i >= 0 && text.charAt(i) >= '0' && text.charAt(i) <= '9'; i--) {
            count++;
        }
        return count;
    }

    private static int countDigitsForward(String text, int fromInclusive) {
        int count = 0;
        for (int i = fromInclusive; i < text.length() && text.charAt(i) >= '0' && text.charAt(i) <= '9'; i++) {
            count++;
        }
        return count;
    }

    private static int characterClassCount(String tok) {
        boolean lower = false, upper = false, digit = false, symbol = false;
        for (int i = 0; i < tok.length(); i++) {
            char c = tok.charAt(i);
            if (c >= 'a' && c <= 'z') lower = true;
            else if (c >= 'A' && c <= 'Z') upper = true;
            else if (c >= '0' && c <= '9') digit = true;
            else symbol = true;
        }
        return (lower ? 1 : 0) + (upper ? 1 : 0) + (digit ? 1 : 0) + (symbol ? 1 : 0);
    }

    private static void addDetection(
            String original,
            MappedView view,
            EntityCategory category,
            int normStart,
            int normEnd,
            String status,
            double confidence,
            String sourceView,
            boolean useFixed,
            Integer fixedStart,
            Integer fixedEnd,
            String fixedEvidence,
            com.aegisai.gateway.common.PolicyAction termActionOverride,
            String ruleDetail,
            List<Detection> out
    ) {
        int origStart;
        int origEnd;
        String evidence;
        if (useFixed) {
            // Appendix C.2: Base64 findings map strictly to the entire original encoded token
            origStart = fixedStart;
            origEnd = fixedEnd;
            evidence = fixedEvidence;
        } else {
            origStart = view.toOriginalStart(normStart);
            origEnd = view.toOriginalEnd(normEnd);
            String viewEv = view.evidenceBetween(normStart, normEnd);
            evidence = viewEv.isEmpty() ? "NONE" : viewEv;
        }
        if (origStart < 0 || origEnd <= origStart || origEnd > original.length()) {
            return;
        }
        String matched = original.substring(origStart, origEnd);
        out.add(new Detection(
                category, origStart, origEnd, matched,
                status, confidence, evidence, sourceView, termActionOverride, ruleDetail
        ));
    }
}
