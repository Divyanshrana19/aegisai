package com.aegisai.gateway.detection;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.aegisai.gateway.common.EntityCategory;
import com.aegisai.gateway.common.PolicyAction;
import com.aegisai.gateway.normalization.NormalizationConfig;
import com.aegisai.gateway.normalization.NormalizedText;
import com.aegisai.gateway.normalization.TextNormalizer;
import com.aegisai.gateway.policy.PolicyDecision;
import com.aegisai.gateway.policy.PolicyEngine;
import com.aegisai.gateway.policy.PolicyEvaluationResult;
import com.aegisai.gateway.policy.PolicyRuleSnapshot;
import com.aegisai.gateway.policy.PolicyRuleSnapshot.CategoryPolicy;
import com.aegisai.gateway.policy.TermMatchMode;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class NormalizationAndPolicyTest {

    private final DetectionEngine detectionEngine = new DetectionEngine();
    private final PolicyEngine policyEngine = new PolicyEngine();
    private final TextNormalizer normalizer = new TextNormalizer();

    private static String syntheticAadhaar(String prefix11) {
        return prefix11 + Checksums.computeVerhoeffCheckDigit(prefix11);
    }

    @Test
    void zeroWidthHomoglyphAndUnicodeDashPreserveExactOriginalSpan() {
        String valid = syntheticAadhaar("49123456789");
        String zw = valid.substring(0, 4) + "\u200B" + valid.substring(4, 8) + "\u2013" + valid.substring(8);
        // Cyrillic А (\u0410), В (\u0412), С (\u0421), Р (\u0420) + fullwidth K (\uFF2B)
        String homoglyphPan = "\u0410\u0412\u0421\u0420\uFF2B1234F";
        String prompt = "Check " + zw + " and PAN " + homoglyphPan + " end.";

        DetectionResult res = detectionEngine.detect(prompt, DetectionConfig.fullEngine(), List.of());

        Detection aadhaar = res.detections().stream()
                .filter(d -> d.category() == EntityCategory.AADHAAR_LIKE)
                .findFirst().orElseThrow();
        assertEquals(zw, prompt.substring(aadhaar.startOffset(), aadhaar.endOffset()));
        assertTrue(aadhaar.normalizationEvidence().contains("ZERO_WIDTH_STRIPPED"));
        assertTrue(aadhaar.normalizationEvidence().contains("UNICODE_SPACE_OR_DASH"));

        Detection pan = res.detections().stream()
                .filter(d -> d.category() == EntityCategory.PAN)
                .findFirst().orElseThrow();
        assertEquals(homoglyphPan, prompt.substring(pan.startOffset(), pan.endOffset()));
        assertTrue(pan.normalizationEvidence().contains("HOMOGLYPH"));
    }

    @Test
    void base64FindingMapsStrictlyToEntireOriginalTokenAndIsNonRecursive() {
        String innerAadhaar = syntheticAadhaar("52345678901");
        String innerPayload = "my id is " + innerAadhaar + " thanks";
        String encoded = Base64.getEncoder().encodeToString(innerPayload.getBytes(StandardCharsets.UTF_8));
        String prompt = "Payload: " + encoded + " done.";

        DetectionResult res = detectionEngine.detect(prompt, DetectionConfig.fullEngine(), List.of());
        Detection match = res.detections().stream()
                .filter(d -> d.category() == EntityCategory.AADHAAR_LIKE)
                .findFirst().orElseThrow();

        // Appendix C.2: replacement boundary is the ENTIRE encoded Base64 token, never an estimated sub-span
        assertEquals(prompt.indexOf(encoded), match.startOffset());
        assertEquals(prompt.indexOf(encoded) + encoded.length(), match.endOffset());
        assertEquals(encoded, match.matchedText());
        assertTrue(match.normalizationEvidence().contains("BASE64_WHOLE_TOKEN"));
        assertFalse(match.toString().contains(innerAadhaar));

        // Double-encoded Base64 must NOT be recursively decoded
        String doubleEncoded = Base64.getEncoder().encodeToString(encoded.getBytes(StandardCharsets.UTF_8));
        DetectionResult doubleRes = detectionEngine.detect("Double: " + doubleEncoded, DetectionConfig.fullEngine(), List.of());
        assertEquals(0, doubleRes.detections().stream()
                .filter(d -> d.category() == EntityCategory.AADHAAR_LIKE)
                .count());

        // Ablation: normalisation off must not decode Base64
        DetectionResult noNorm = detectionEngine.detect(prompt, DetectionConfig.ablationNormalizationOff(), List.of());
        assertEquals(0, noNorm.detections().stream()
                .filter(d -> d.category() == EntityCategory.AADHAAR_LIKE)
                .count());
    }

    @Test
    void malformedAndOversizedBase64AreSafelyIgnored() {
        String huge = Base64.getEncoder().encodeToString("A".repeat(5000).getBytes(StandardCharsets.UTF_8));
        String malformed = "NotBase64===!!! and short QUJDRA==";
        NormalizedText norm = normalizer.normalize(huge + " " + malformed, NormalizationConfig.full());
        assertEquals(0, norm.getBase64Candidates().size());
    }

    @Test
    void policyPrecedenceBlockOverMaskOverAllowAndAdjacentSpansStaySeparate() {
        Map<EntityCategory, CategoryPolicy> map = new EnumMap<>(EntityCategory.class);
        map.put(EntityCategory.EMAIL, new CategoryPolicy(EntityCategory.EMAIL, PolicyAction.ALLOW, 70, true, "allow email"));
        map.put(EntityCategory.PAN, new CategoryPolicy(EntityCategory.PAN, PolicyAction.MASK, 90, true, "mask pan"));
        map.put(EntityCategory.API_CREDENTIAL, new CategoryPolicy(EntityCategory.API_CREDENTIAL, PolicyAction.BLOCK, 100, true, "block cred"));
        map.put(EntityCategory.IFSC, new CategoryPolicy(EntityCategory.IFSC, PolicyAction.MASK, 70, false, "disabled ifsc"));
        PolicyRuleSnapshot snapshot = new PolicyRuleSnapshot(map, List.of());

        // Overlapping: ALLOW (0..10), MASK (5..15), BLOCK (12..20) -> single cluster [0..20) BLOCK
        // Adjacent: PAN (20..30) -> separate cluster [20..30) MASK (strict overlap: 20 < 20 is false!)
        // Disabled: IFSC (32..43) -> ALLOW with RULE_DISABLED
        List<Detection> detections = List.of(
                new Detection(EntityCategory.IFSC, 32, 43, "SBIN0001234", "IFSC_FORMAT_VALID", 0.9, "NONE", "PRIMARY", null, "ifsc"),
                new Detection(EntityCategory.PAN, 20, 30, "ABCPK1234F", "PAN_FORMAT_VALID", 0.9, "NONE", "PRIMARY", null, "pan"),
                new Detection(EntityCategory.EMAIL, 0, 10, "a@b.comxxx", "EMAIL_FORMAT_VALID", 0.9, "NONE", "PRIMARY", null, "email"),
                new Detection(EntityCategory.API_CREDENTIAL, 12, 20, "sk-xxxxx", "FORMAT_MATCH", 0.95, "NONE", "PRIMARY", null, "cred"),
                new Detection(EntityCategory.PAN, 5, 15, "ABCPK1234F", "PAN_FORMAT_VALID", 0.9, "NONE", "PRIMARY", null, "pan")
        );

        PolicyEvaluationResult result = policyEngine.evaluate(detections, snapshot);
        assertEquals(PolicyAction.BLOCK, result.overallAction());
        assertEquals(3, result.decisions().size());

        PolicyDecision first = result.decisions().get(0);
        assertEquals(0, first.startOffset());
        assertEquals(20, first.endOffset());
        assertEquals(PolicyAction.BLOCK, first.action());
        assertEquals(EntityCategory.API_CREDENTIAL, first.primaryCategory());
        assertEquals(3, first.evidence().size());

        PolicyDecision second = result.decisions().get(1);
        assertEquals(20, second.startOffset());
        assertEquals(30, second.endOffset());
        assertEquals(PolicyAction.MASK, second.action());

        PolicyDecision third = result.decisions().get(2);
        assertEquals(32, third.startOffset());
        assertEquals(43, third.endOffset());
        assertEquals(PolicyAction.ALLOW, third.action());
        assertTrue(third.reason().startsWith("RULE_DISABLED"));
    }

    @Test
    void forcedPolicyReplayOverridesAllRulesAndTerms() {
        RestrictedTermRule term = new RestrictedTermRule(
                1L, "PROJECT_GARUDA_SECRET", TermMatchMode.EXACT, PolicyAction.BLOCK, true, "codename"
        );
        PolicyRuleSnapshot baseline = PolicyRuleSnapshot.defaultAcademicBaseline(List.of(term));
        List<Detection> detections = detectionEngine.detect(
                "Share PROJECT_GARUDA_SECRET and rohan@example.in", DetectionConfig.fullEngine(), List.of(term)
        ).detections();

        assertEquals(PolicyAction.ALLOW, policyEngine.evaluate(detections, baseline.withForcedAction(PolicyAction.ALLOW)).overallAction());
        assertEquals(PolicyAction.MASK, policyEngine.evaluate(detections, baseline.withForcedAction(PolicyAction.MASK)).overallAction());
        assertEquals(PolicyAction.BLOCK, policyEngine.evaluate(detections, baseline.withForcedAction(PolicyAction.BLOCK)).overallAction());
    }
}
