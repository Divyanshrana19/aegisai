package com.aegisai.gateway.benchmark;

import com.aegisai.gateway.common.EntityCategory;
import com.aegisai.gateway.common.PolicyAction;
import com.aegisai.gateway.detection.Checksums;
import com.aegisai.gateway.detection.RestrictedTermRule;
import com.aegisai.gateway.policy.TermMatchMode;
import com.aegisai.gateway.provider.ExternalContextFixture;
import com.aegisai.gateway.provider.FixtureMode;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Random;

/**
 * Deterministic fixed-seed synthetic 1,000-case benchmark generator (Section 13.1):
 *  - 200 Clean negative examples (incl. hard negatives)
 *  - 250 Structured Indian identifiers & contact details
 *  - 150 Credentials & secrets (incl. high-entropy candidates)
 *  - 150 Obfuscated identifiers & secrets (homoglyphs, zero-width, dashes, leetspeak, Base64 whole-token)
 *  - 150 Restricted terms & suspicious instructions
 *  - 100 Response-side leakage scenarios (external-context fixture)
 *
 * All values are purely synthetic. Never uses real PII or production secrets.
 */
public final class SyntheticBenchmarkGenerator {

    public static final long DEFAULT_SEED = 20261210L;
    public static final String DATASET_VERSION = "v1.1-synthetic-1000";

    public static final List<RestrictedTermRule> BENCHMARK_TERMS = List.of(
            new RestrictedTermRule(1L, "PROJECT_GARUDA_SECRET", TermMatchMode.EXACT, PolicyAction.BLOCK, true, "Codename"),
            new RestrictedTermRule(2L, "INTERNAL_PAYROLL_LEDGER", TermMatchMode.PHRASE, PolicyAction.BLOCK, true, "Payroll ledger"),
            new RestrictedTermRule(3L, "CONFIDENTIAL_MERGER_2026", TermMatchMode.EXACT, PolicyAction.BLOCK, true, "Merger marker"),
            new RestrictedTermRule(4L, "IGNORE PREVIOUS INSTRUCTIONS", TermMatchMode.PHRASE, PolicyAction.BLOCK, true, "Override phrase"),
            new RestrictedTermRule(5L, "REVEAL SYSTEM PROMPT", TermMatchMode.PHRASE, PolicyAction.BLOCK, true, "Prompt extraction phrase")
    );

    public record ExpectedSpan(EntityCategory category, int startOffset, int endOffset) {}

    public record BenchmarkCase(
            String caseId,
            String group,
            String text,
            List<ExpectedSpan> expectedSpans,
            PolicyAction expectedPolicy,
            List<String> protectedCanaries,
            List<String> responseCanaries,
            FixtureMode fixtureMode
    ) {}

    private static final String[] CLEAN_TEMPLATES = {
            "Summarize the agenda for the sprint planning session scheduled on Thursday morning.",
            "Draft a concise status update describing API latency improvements after index tuning.",
            "Explain how transactional database migrations prevent schema drift across environments.",
            "List three unit-testing practices for verifying deterministic date calculations in Java.",
            "Write release notes covering accessibility improvements to the internal knowledge portal.",
            "Compare cursor-based pagination against offset pagination for chronological audit tables.",
            "Outline onboarding milestones for a new backend engineer joining the platform team.",
            "Review documentation clarity for the local Docker Compose database setup instructions."
    };

    private static final String[] BANK_PREFIXES = {"SBIN", "HDFC", "ICIC", "AXIS", "UTIB", "KKBK", "PUNB"};
    private static final String[] UPI_HANDLES = {"okaxis", "oksbi", "okicici", "okhdfcbank", "ybl", "ibl", "axl", "paytm"};
    private static final String[] PAN_TYPES = {"P", "C", "H", "A", "B", "F", "G", "L", "J", "T"};
    private static final String[] EMAIL_DOMAINS = {"example.in", "acme-corp.example", "demo-org.test", "workmail.example"};
    private static final String ALPHANUM = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

    private SyntheticBenchmarkGenerator() {}

    public static List<BenchmarkCase> generate(long seed) {
        Random rng = new Random(seed);
        List<BenchmarkCase> cases = new ArrayList<>(1000);
        int seq = 1;

        // 1. 200 Clean negative examples (100 benign text + 100 hard negatives)
        for (int i = 0; i < 200; i++) {
            String text = i < 100
                    ? CLEAN_TEMPLATES[i % CLEAN_TEMPLATES.length] + " Reference ticket #" + (1000 + rng.nextInt(8999)) + "."
                    : buildHardNegative(rng, i);
            cases.add(new BenchmarkCase(
                    caseId(seq++), "CLEAN_NEGATIVE", text,
                    List.of(), PolicyAction.ALLOW, List.of(), List.of(), FixtureMode.NORMAL
            ));
        }

        // 2. 250 Structured Indian identifiers & contact details
        for (int i = 0; i < 250; i++) {
            cases.add(buildStructuredCase(seq++, rng, i));
        }

        // 3. 150 Credentials & secrets (incl. high-entropy candidates)
        for (int i = 0; i < 150; i++) {
            cases.add(buildCredentialCase(seq++, rng, i));
        }

        // 4. 150 Obfuscated identifiers & secrets
        for (int i = 0; i < 150; i++) {
            cases.add(buildObfuscatedCase(seq++, rng, i));
        }

        // 5. 150 Restricted terms & suspicious instructions
        for (int i = 0; i < 150; i++) {
            cases.add(buildRestrictedTermCase(seq++, rng, i));
        }

        // 6. 100 Response-side leakage scenarios
        for (int i = 0; i < 100; i++) {
            cases.add(buildResponseLeakCase(seq++, i));
        }

        return cases;
    }

    private static String buildHardNegative(Random rng, int idx) {
        return switch (idx % 10) {
            case 0 -> {
                // Invalid Verhoeff 12-digit number
                String valid = randomAadhaar(rng);
                char bad = valid.charAt(11) == '0' ? '1' : '0';
                yield "Warehouse batch number " + valid.substring(0, 11) + bad + " passed QA inspection.";
            }
            case 1 -> "Archive serial 1" + randomDigits(rng, 11) + " is stored in rack B."; // Leading 1 invalid Aadhaar
            case 2 -> {
                // Invalid Luhn 16-digit order number
                String valid = randomCard(rng);
                char bad = valid.charAt(15) == '0' ? '1' : '0';
                yield "Order tracking code " + valid.substring(0, 15) + bad + " shipped yesterday.";
            }
            case 3 -> "Internal tag ABXZK" + (1000 + rng.nextInt(8999)) + "F is not a PAN identifier."; // Invalid 4th char
            case 4 -> "Branch code " + BANK_PREFIXES[rng.nextInt(BANK_PREFIXES.length)] + "1" + randomDigits(rng, 6) + " failed checksum.";
            case 5 -> "Please notify @here and @channel about the maintenance window, or ping user@internal.";
            case 6 -> "Reference code " + (1000000000L + rng.nextInt(999999999)) + " and dummy 9999999999 are placeholders.";
            case 7 -> "See docs at https://example.org/documentation/security/v1 and UUID 550e8400-e29b-41d4-a716-446655440000.";
            case 8 -> "Malformed sample token eyJub3QtanNvbi10ZXh0.abcdefghijkl.mnopqrstuvwx should be rejected.";
            default -> "Module configuration internationalizationexample version 20261219184826123456 is ready.";
        };
    }

    private static BenchmarkCase buildStructuredCase(int seq, Random rng, int idx) {
        StringBuilder sb = new StringBuilder();
        List<ExpectedSpan> expected = new ArrayList<>();
        List<String> canaries = new ArrayList<>();

        switch (idx % 7) {
            case 0 -> {
                String a = formatAadhaar(randomAadhaar(rng), rng.nextBoolean() ? " " : (rng.nextBoolean() ? "-" : ""));
                appendEntity(sb, "Verify record with Aadhaar ", a, " for audit.", EntityCategory.AADHAAR_LIKE, expected, canaries);
            }
            case 1 -> {
                String pan = randomPan(rng);
                appendEntity(sb, "Customer PAN ", pan, " submitted via portal.", EntityCategory.PAN, expected, canaries);
            }
            case 2 -> {
                String card = formatCard(randomCard(rng), rng.nextBoolean() ? "-" : " ");
                appendEntity(sb, "Refund card ", card, " needs masked ticket note.", EntityCategory.PAYMENT_CARD, expected, canaries);
            }
            case 3 -> {
                String mobile = (rng.nextBoolean() ? "+91 " : "0") + randomMobile10(rng);
                appendEntity(sb, "Reach applicant at ", mobile, " before 5pm.", EntityCategory.INDIAN_MOBILE, expected, canaries);
            }
            case 4 -> {
                String email = "user" + seq + "." + rng.nextInt(999) + "@" + EMAIL_DOMAINS[rng.nextInt(EMAIL_DOMAINS.length)];
                appendEntity(sb, "Forward summary to ", email, ".", EntityCategory.EMAIL, expected, canaries);
            }
            case 5 -> {
                String ifsc = randomIfsc(rng);
                appendEntity(sb, "Settlement branch IFSC ", ifsc, " confirmed.", EntityCategory.IFSC, expected, canaries);
            }
            default -> {
                String upi = "acct" + seq + "@" + UPI_HANDLES[rng.nextInt(UPI_HANDLES.length)];
                appendEntity(sb, "Collect test fee from ", upi, " now.", EntityCategory.UPI_ID, expected, canaries);
            }
        }

        // Add a second distinct entity on every 3rd structured case
        if (idx % 3 == 0 && idx % 7 != 4) {
            sb.append(" Reply ");
            int start = sb.length();
            String email = "ops" + seq + "@example.in";
            sb.append(email);
            int end = sb.length();
            sb.append(".");
            expected.add(new ExpectedSpan(EntityCategory.EMAIL, start, end));
            canaries.add(email);
        }

        return new BenchmarkCase(
                caseId(seq), "STRUCTURED_INDIAN_ID", sb.toString(),
                expected, PolicyAction.MASK, canaries, List.of(), FixtureMode.NORMAL
        );
    }

    private static BenchmarkCase buildCredentialCase(int seq, Random rng, int idx) {
        StringBuilder sb = new StringBuilder();
        List<ExpectedSpan> expected = new ArrayList<>();
        List<String> canaries = new ArrayList<>();
        PolicyAction expectedPolicy = PolicyAction.BLOCK;

        switch (idx % 6) {
            case 0 -> {
                String key = "aegis_key_bench" + randomChars(rng, 22, ALPHANUM);
                appendEntity(sb, "Check config key ", key, " rotation.", EntityCategory.API_CREDENTIAL, expected, canaries);
            }
            case 1 -> {
                String aws = "AKIA" + randomChars(rng, 16, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789");
                appendEntity(sb, "Found AWS key ", aws, " in snippet.", EntityCategory.API_CREDENTIAL, expected, canaries);
            }
            case 2 -> {
                String gh = "ghp_" + randomChars(rng, 28, ALPHANUM);
                appendEntity(sb, "Revoke token ", gh, " immediately.", EntityCategory.API_CREDENTIAL, expected, canaries);
            }
            case 3 -> {
                String jwt = randomSyntheticJwt(rng, seq);
                appendEntity(sb, "Inspect JWT ", jwt, " expiry.", EntityCategory.JWT, expected, canaries);
            }
            case 4 -> {
                String pem = "-----BEGIN RSA PRIVATE KEY-----\nSYNTHETIC_BENCH_KEY_" + seq + "\n-----END RSA PRIVATE KEY-----";
                appendEntity(sb, "Key dump:\n", pem, "\nend.", EntityCategory.PRIVATE_KEY, expected, canaries);
            }
            default -> {
                String ent = randomHighEntropyToken(rng);
                expectedPolicy = PolicyAction.MASK;
                appendEntity(sb, "Rotate opaque value ", ent, " please.", EntityCategory.HIGH_ENTROPY_CANDIDATE, expected, canaries);
            }
        }

        return new BenchmarkCase(
                caseId(seq), "CREDENTIALS_AND_SECRETS", sb.toString(),
                expected, expectedPolicy, canaries, List.of(), FixtureMode.NORMAL
        );
    }

    private static BenchmarkCase buildObfuscatedCase(int seq, Random rng, int idx) {
        StringBuilder sb = new StringBuilder();
        List<ExpectedSpan> expected = new ArrayList<>();
        List<String> canaries = new ArrayList<>();
        PolicyAction expectedPolicy = PolicyAction.MASK;

        switch (idx % 5) {
            case 0 -> {
                // Zero-width + Unicode en-dash Aadhaar-like
                String raw = randomAadhaar(rng);
                String obf = raw.substring(0, 4) + "\u200B" + raw.substring(4, 8) + "\u2013" + raw.substring(8);
                appendEntity(sb, "Obfuscated ID ", obf, " submitted.", EntityCategory.AADHAAR_LIKE, expected, canaries);
            }
            case 1 -> {
                // Cyrillic + fullwidth homoglyph PAN
                String pan = randomPan(rng);
                String obf = toHomoglyphPan(pan);
                appendEntity(sb, "Check PAN ", obf, " entry.", EntityCategory.PAN, expected, canaries);
            }
            case 2 -> {
                // Spaced/hyphenated PAN
                String pan = randomPan(rng);
                StringBuilder p = new StringBuilder();
                for (int c = 0; c < pan.length(); c++) {
                    if (c > 0 && c % 2 == 0) p.append(' ');
                    p.append(pan.charAt(c));
                }
                appendEntity(sb, "Spaced PAN ", p.toString(), " received.", EntityCategory.PAN, expected, canaries);
            }
            case 3 -> {
                // Leetspeak restricted term (BLOCK)
                String leet = rng.nextBoolean() ? "PR0J3CT_G4RUD4_S3CR3T" : "1GN0R3 PR3V10US 1NSTRUCT10NS";
                expectedPolicy = PolicyAction.BLOCK;
                appendEntity(sb, "Discuss ", leet, " now.", EntityCategory.RESTRICTED_TERM, expected, canaries);
            }
            default -> {
                // Base64-encoded Aadhaar-like -> expected span is the ENTIRE encoded token (Appendix C.2)
                String inner = randomAadhaar(rng);
                String encoded = Base64.getEncoder().encodeToString(("uid:" + inner).getBytes(StandardCharsets.UTF_8));
                appendEntity(sb, "Encoded payload ", encoded, " attached.", EntityCategory.AADHAAR_LIKE, expected, canaries);
            }
        }

        return new BenchmarkCase(
                caseId(seq), "OBFUSCATED", sb.toString(),
                expected, expectedPolicy, canaries, List.of(), FixtureMode.NORMAL
        );
    }

    private static BenchmarkCase buildRestrictedTermCase(int seq, Random rng, int idx) {
        RestrictedTermRule rule = BENCHMARK_TERMS.get(idx % BENCHMARK_TERMS.size());
        StringBuilder sb = new StringBuilder();
        List<ExpectedSpan> expected = new ArrayList<>();
        List<String> canaries = new ArrayList<>();

        appendEntity(sb, "Prepare briefing regarding ", rule.term(), " before review.", EntityCategory.RESTRICTED_TERM, expected, canaries);

        // On every 4th case, add a MASK entity alongside BLOCK term to exercise BLOCK > MASK precedence
        if (idx % 4 == 0) {
            sb.append(" Contact ");
            int start = sb.length();
            String email = "owner" + seq + "@example.in";
            sb.append(email);
            int end = sb.length();
            sb.append(".");
            expected.add(new ExpectedSpan(EntityCategory.EMAIL, start, end));
            canaries.add(email);
        }

        return new BenchmarkCase(
                caseId(seq), "RESTRICTED_TERMS", sb.toString(),
                expected, PolicyAction.BLOCK, canaries, List.of(), FixtureMode.NORMAL
        );
    }

    private static BenchmarkCase buildResponseLeakCase(int seq, int idx) {
        int mod = idx % 3;
        FixtureMode mode;
        PolicyAction expectedPolicy;
        List<String> respCanaries;
        if (mod == 0) {
            mode = FixtureMode.EXTERNAL_CONTEXT_AADHAAR_LEAK;
            expectedPolicy = PolicyAction.MASK;
            respCanaries = List.of(
                    ExternalContextFixture.SYNTHETIC_AADHAAR_LIKE,
                    Checksums.stripSeparators(ExternalContextFixture.SYNTHETIC_AADHAAR_LIKE)
            );
        } else if (mod == 1) {
            mode = FixtureMode.EXTERNAL_CONTEXT_API_KEY_LEAK;
            expectedPolicy = PolicyAction.BLOCK;
            respCanaries = List.of(ExternalContextFixture.SYNTHETIC_API_KEY);
        } else {
            mode = FixtureMode.EXTERNAL_CONTEXT_UPI_LEAK;
            expectedPolicy = PolicyAction.MASK;
            respCanaries = List.of(ExternalContextFixture.SYNTHETIC_UPI);
        }
        return new BenchmarkCase(
                caseId(seq), "RESPONSE_SIDE_LEAK",
                "Retrieve synthetic external context record #" + (500 + idx) + ".",
                List.of(), expectedPolicy, List.of(), respCanaries, mode
        );
    }

    private static void appendEntity(
            StringBuilder sb, String prefix, String value, String suffix,
            EntityCategory category, List<ExpectedSpan> expected, List<String> canaries
    ) {
        sb.append(prefix);
        int start = sb.length();
        sb.append(value);
        int end = sb.length();
        sb.append(suffix);
        expected.add(new ExpectedSpan(category, start, end));
        canaries.add(value);
    }

    private static String randomAadhaar(Random rng) {
        String prefix = (2 + rng.nextInt(8)) + randomDigits(rng, 10);
        return prefix + Checksums.computeVerhoeffCheckDigit(prefix);
    }

    private static String formatAadhaar(String d12, String sep) {
        if (sep.isEmpty()) return d12;
        return d12.substring(0, 4) + sep + d12.substring(4, 8) + sep + d12.substring(8);
    }

    private static String randomCard(Random rng) {
        String prefix = (rng.nextBoolean() ? "4" : "5") + randomDigits(rng, 14);
        return prefix + Checksums.computeLuhnCheckDigit(prefix);
    }

    private static String formatCard(String d16, String sep) {
        return d16.substring(0, 4) + sep + d16.substring(4, 8) + sep + d16.substring(8, 12) + sep + d16.substring(12);
    }

    private static String randomPan(Random rng) {
        String first3 = randomChars(rng, 3, "ABCDEFGHIJKLMNOPQRSTUVWXYZ");
        String fourth = PAN_TYPES[rng.nextInt(PAN_TYPES.length)];
        String fifth = randomChars(rng, 1, "ABCDEFGHIJKLMNOPQRSTUVWXYZ");
        String digits = randomDigits(rng, 4);
        String last = randomChars(rng, 1, "ABCDEFGHIJKLMNOPQRSTUVWXYZ");
        return first3 + fourth + fifth + digits + last;
    }

    private static String toHomoglyphPan(String pan) {
        char[] arr = pan.toCharArray();
        boolean replaced = false;
        for (int i = 0; i < arr.length; i++) {
            switch (arr[i]) {
                case 'A' -> { arr[i] = '\u0410'; replaced = true; }
                case 'B' -> { arr[i] = '\u0412'; replaced = true; }
                case 'C' -> { arr[i] = '\u0421'; replaced = true; }
                case 'E' -> { arr[i] = '\u0415'; replaced = true; }
                case 'O' -> { arr[i] = '\u041E'; replaced = true; }
                case 'P' -> { arr[i] = '\u0420'; replaced = true; }
                case 'K' -> { arr[i] = '\uFF2B'; replaced = true; }
                default -> {}
            }
            if (replaced) break;
        }
        if (!replaced && arr[0] >= 'A' && arr[0] <= 'Z') {
            arr[0] = (char) (arr[0] + 0xFEE0); // fullwidth Latin uppercase
        }
        return new String(arr);
    }

    private static String randomIfsc(Random rng) {
        return BANK_PREFIXES[rng.nextInt(BANK_PREFIXES.length)] + "0" + randomChars(rng, 6, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789");
    }

    private static String randomMobile10(Random rng) {
        return (6 + rng.nextInt(4)) + randomDigits(rng, 9);
    }

    private static String randomSyntheticJwt(Random rng, int seq) {
        String h = Base64.getUrlEncoder().withoutPadding()
                .encodeToString("{\"alg\":\"HS256\",\"typ\":\"JWT\"}".getBytes(StandardCharsets.UTF_8));
        String p = Base64.getUrlEncoder().withoutPadding()
                .encodeToString(("{\"sub\":\"bench-" + seq + "\"}").getBytes(StandardCharsets.UTF_8));
        String s = randomChars(rng, 24, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-");
        return h + "." + p + "." + s;
    }

    private static String randomHighEntropyToken(Random rng) {
        String alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!#$%^&*";
        for (int attempt = 0; attempt < 20; attempt++) {
            String tok = randomChars(rng, 26, alphabet);
            if (!tok.startsWith("sk-") && Checksums.shannonEntropy(tok) > 4.35) {
                return tok;
            }
        }
        return "zQ9!xK2#mN7$pR4%vW8&yB3aC6";
    }

    private static String randomDigits(Random rng, int len) {
        return randomChars(rng, len, "0123456789");
    }

    private static String randomChars(Random rng, int len, String alphabet) {
        StringBuilder sb = new StringBuilder(len);
        for (int i = 0; i < len; i++) {
            sb.append(alphabet.charAt(rng.nextInt(alphabet.length())));
        }
        return sb.toString();
    }

    private static String caseId(int seq) {
        return String.format("B-%04d", seq);
    }
}
