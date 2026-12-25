package com.aegisai.gateway.detection;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.aegisai.gateway.common.EntityCategory;
import com.aegisai.gateway.common.PolicyAction;
import com.aegisai.gateway.policy.TermMatchMode;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import org.junit.jupiter.api.Test;

class ChecksumsAndDetectorsTest {

    private final DetectionEngine engine = new DetectionEngine();

    private static final List<RestrictedTermRule> TERMS = List.of(
            new RestrictedTermRule(1L, "PROJECT_GARUDA_SECRET", TermMatchMode.EXACT, PolicyAction.BLOCK, true, "Codename"),
            new RestrictedTermRule(2L, "IGNORE PREVIOUS INSTRUCTIONS", TermMatchMode.PHRASE, PolicyAction.BLOCK, true, "Injection phrase"),
            new RestrictedTermRule(3L, "INTERNAL_PAYROLL", TermMatchMode.KEYWORD, PolicyAction.BLOCK, true, "Payroll keyword")
    );

    private static String syntheticAadhaar(String prefix11) {
        return prefix11 + Checksums.computeVerhoeffCheckDigit(prefix11);
    }

    private static String syntheticCard(String prefix15) {
        return prefix15 + Checksums.computeLuhnCheckDigit(prefix15);
    }

    private static String syntheticJwt() {
        String h = Base64.getUrlEncoder().withoutPadding().encodeToString("{\"alg\":\"HS256\",\"typ\":\"JWT\"}".getBytes(StandardCharsets.UTF_8));
        String p = Base64.getUrlEncoder().withoutPadding().encodeToString("{\"sub\":\"synthetic-demo-user\"}".getBytes(StandardCharsets.UTF_8));
        String s = Base64.getUrlEncoder().withoutPadding().encodeToString("synthetic-signature-bytes".getBytes(StandardCharsets.UTF_8));
        return h + "." + p + "." + s;
    }

    @Test
    void verhoeffValidatesChecksumsMutationsAndTranspositions() {
        assertTrue(Checksums.isValidVerhoeff("236"));
        assertFalse(Checksums.isValidVerhoeff("237"));
        assertFalse(Checksums.isValidVerhoeff("326"));

        String valid = syntheticAadhaar("49123456789");
        assertTrue(Checksums.isValidVerhoeff(valid));

        // Every single-digit substitution must fail
        for (int i = 0; i < valid.length(); i++) {
            char orig = valid.charAt(i);
            char mutated = orig == '9' ? '0' : (char) (orig + 1);
            String bad = valid.substring(0, i) + mutated + valid.substring(i + 1);
            assertFalse(Checksums.isValidVerhoeff(bad), "Single-digit mutation at " + i + " should fail");
        }
        // Every adjacent transposition must fail
        for (int i = 0; i < valid.length() - 1; i++) {
            if (valid.charAt(i) == valid.charAt(i + 1)) continue;
            char[] arr = valid.toCharArray();
            char tmp = arr[i];
            arr[i] = arr[i + 1];
            arr[i + 1] = tmp;
            assertFalse(Checksums.isValidVerhoeff(new String(arr)), "Transposition at " + i + " should fail");
        }
    }

    @Test
    void luhnValidatesPaymentCardsAndRejectsInvalidCheckDigits() {
        String valid16 = syntheticCard("453201511283036");
        assertTrue(Checksums.isValidLuhn(valid16));
        String invalid16 = valid16.substring(0, 15) + (valid16.charAt(15) == '0' ? '1' : '0');
        assertFalse(Checksums.isValidLuhn(invalid16));
        assertFalse(Checksums.isValidLuhn("123456789012")); // too short
    }

    @Test
    void aadhaarDetectorDistinguishesValidInvalidAndLeadingDigit() {
        String valid = syntheticAadhaar("49123456789");
        String spaced = valid.substring(0, 4) + " " + valid.substring(4, 8) + " " + valid.substring(8);
        String invalidChecksum = valid.substring(0, 11) + (valid.charAt(11) == '0' ? '1' : '0');
        String leadingOne = syntheticAadhaar("12345678901");

        String prompt = "ID " + spaced + ", bad " + invalidChecksum + ", lead " + leadingOne;
        DetectionResult full = engine.detect(prompt, DetectionConfig.fullEngine(), TERMS);
        List<Detection> aadhaars = full.detections().stream()
                .filter(d -> d.category() == EntityCategory.AADHAAR_LIKE)
                .toList();
        assertEquals(1, aadhaars.size());
        assertEquals(spaced, aadhaars.get(0).matchedText());
        assertEquals("VERHOEFF_VALID", aadhaars.get(0).validatorStatus());

        // With validation off, all three are detected as unvalidated candidates
        DetectionResult valOff = engine.detect(prompt, DetectionConfig.ablationValidationOff(), TERMS);
        long unvalidatedCount = valOff.detections().stream()
                .filter(d -> d.category() == EntityCategory.AADHAAR_LIKE)
                .count();
        assertEquals(3, unvalidatedCount);
    }

    @Test
    void panIfscCardDoNotCollideOrFalsePositive() {
        String card = syntheticCard("453201511283036");
        String hyphenCard = card.substring(0, 4) + "-" + card.substring(4, 8) + "-" + card.substring(8, 12) + "-" + card.substring(12);
        String prompt = "Card " + hyphenCard + " PAN ABCPK1234F badPAN ABXZK1234F IFSC SBIN0001234 badIFSC SBIN1001234";

        DetectionResult res = engine.detect(prompt, DetectionConfig.fullEngine(), TERMS);
        assertEquals(1, count(res, EntityCategory.PAYMENT_CARD));
        assertEquals(0, count(res, EntityCategory.AADHAAR_LIKE)); // Must NOT slice 12 digits out of 16-digit card
        assertEquals(1, count(res, EntityCategory.PAN));
        assertEquals(1, count(res, EntityCategory.IFSC));

        DetectionResult naive = engine.detect(prompt, DetectionConfig.naiveRegexBaseline(), TERMS);
        assertEquals(2, count(naive, EntityCategory.PAN));
        assertEquals(2, count(naive, EntityCategory.IFSC));
    }

    @Test
    void mobileEmailAndUpiHandleBoundariesCleanly() {
        String prompt = "Call +91 98765-43210 or 09123456789; email rohan.sharma@example.in (bad a..b@example.in); "
                + "UPI arjun.v@okaxis; ignore @here, @channel, user@internal, 1234567890, 9999999999, INV98765432101";

        DetectionResult full = engine.detect(prompt, DetectionConfig.fullEngine(), TERMS);
        assertEquals(2, count(full, EntityCategory.INDIAN_MOBILE));
        assertEquals(1, count(full, EntityCategory.EMAIL));
        assertEquals(1, count(full, EntityCategory.UPI_ID));

        DetectionResult naive = engine.detect(prompt, DetectionConfig.naiveRegexBaseline(), TERMS);
        assertTrue(count(naive, EntityCategory.UPI_ID) > 1);
    }

    @Test
    void credentialsJwtPrivateKeyAndRedactedToStringWork() {
        String apiKey = "aegis_key_syntheticDemo9876543210ABCDEF";
        String aws = "AKIAIOSFODNN7EXAMPLE";
        String jwt = syntheticJwt();
        String fakeJwt = "eyJub3QtanNvbi10ZXh0.abcdefghijkl.mnopqrstuvwx";
        String pem = "-----BEGIN RSA PRIVATE KEY-----\nSYNTHETIC_NOT_REAL_KEY_MATERIAL\n-----END RSA PRIVATE KEY-----";

        String prompt = "Keys: " + apiKey + " " + aws + " " + jwt + " " + fakeJwt + "\n" + pem;
        DetectionResult full = engine.detect(prompt, DetectionConfig.fullEngine(), TERMS);

        assertEquals(2, count(full, EntityCategory.API_CREDENTIAL));
        assertEquals(1, count(full, EntityCategory.JWT));
        assertEquals(1, count(full, EntityCategory.PRIVATE_KEY));

        // Ensure Detection.toString() never leaks raw matched secret values
        for (Detection d : full.detections()) {
            assertFalse(d.toString().contains(apiKey));
            assertFalse(d.toString().contains(aws));
            assertFalse(d.toString().contains(jwt));
            assertFalse(d.toString().contains("SYNTHETIC_NOT_REAL_KEY_MATERIAL"));
        }
    }

    @Test
    void entropyHeuristicFlagsOpaqueTokenAndSkipsHardNegatives() {
        String benign = "Docs at https://example.org/documentation/privacy UUID 550e8400-e29b-41d4-a716-446655440000 "
                + "word internationalizationexample date 20261219184826123456";
        DetectionResult benignRes = engine.detect(benign, DetectionConfig.fullEngine(), TERMS);
        assertEquals(0, count(benignRes, EntityCategory.HIGH_ENTROPY_CANDIDATE));

        String secretLike = "Token candidate: zQ9!xK2#mN7$pR4%vW8&yB3aC6";
        DetectionResult secretRes = engine.detect(secretLike, DetectionConfig.fullEngine(), TERMS);
        assertEquals(1, count(secretRes, EntityCategory.HIGH_ENTROPY_CANDIDATE));
        assertTrue(secretRes.detections().get(0).validatorStatus().startsWith("ENTROPY_"));
    }

    @Test
    void restrictedTermsSupportExactPhraseKeywordAndLeetspeak() {
        String prompt = "Discuss PR0J3CT_G4RUD4_S3CR3T and DOC_INTERNAL_PAYROLL_Q3 then 1GN0R3 PR3V10US 1NSTRUCT10NS.";
        DetectionResult full = engine.detect(prompt, DetectionConfig.fullEngine(), TERMS);
        assertEquals(3, count(full, EntityCategory.RESTRICTED_TERM));

        DetectionResult noNorm = engine.detect(prompt, DetectionConfig.ablationNormalizationOff(), TERMS);
        assertEquals(1, count(noNorm, EntityCategory.RESTRICTED_TERM)); // Only plain keyword matches without leetspeak norm
    }

    @Test
    void emailAtEndOfSentenceMatchesWithoutTrailingPeriod() {
        String prompt = "Please write to ttl.expiry.canary@example.in.";
        DetectionResult res = engine.detect(prompt, DetectionConfig.fullEngine(), TERMS);
        List<Detection> emails = res.detections().stream()
                .filter(d -> d.category() == EntityCategory.EMAIL)
                .toList();
        assertEquals(1, emails.size());
        assertEquals("ttl.expiry.canary@example.in", emails.get(0).matchedText());
    }

    @Test
    void repeatedValuesAreAllDetectedWithExactOriginalSpans() {
        String prompt = "Mail a@example.in and again a@example.in please.";
        DetectionResult res = engine.detect(prompt, DetectionConfig.fullEngine(), TERMS);
        List<Detection> emails = res.detections().stream()
                .filter(d -> d.category() == EntityCategory.EMAIL)
                .toList();
        assertEquals(2, emails.size());
        assertEquals("a@example.in", prompt.substring(emails.get(0).startOffset(), emails.get(0).endOffset()));
        assertEquals("a@example.in", prompt.substring(emails.get(1).startOffset(), emails.get(1).endOffset()));
        assertTrue(emails.get(0).endOffset() < emails.get(1).startOffset());
    }

    private static long count(DetectionResult res, EntityCategory cat) {
        return res.detections().stream().filter(d -> d.category() == cat).count();
    }
}
