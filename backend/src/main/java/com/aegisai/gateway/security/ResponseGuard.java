package com.aegisai.gateway.security;

import com.aegisai.gateway.common.EntityCategory;
import com.aegisai.gateway.common.PolicyAction;
import com.aegisai.gateway.detection.DetectionConfig;
import com.aegisai.gateway.detection.DetectionEngine;
import com.aegisai.gateway.detection.DetectionResult;
import com.aegisai.gateway.policy.PolicyDecision;
import com.aegisai.gateway.policy.PolicyEngine;
import com.aegisai.gateway.policy.PolicyEvaluationResult;
import com.aegisai.gateway.policy.PolicyRuleSnapshot;
import com.aegisai.gateway.tokenization.TokenVault;
import com.aegisai.gateway.tokenization.TokenVault.RestoreResult;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.regex.Matcher;
import org.springframework.stereotype.Component;

/**
 * Inbound response guard (FR-09, FR-10, Sections 7.2 & 9.6).
 * Enforces strict order:
 *  1. Bound response size.
 *  2. Scan provider output for sensitive patterns and apply response-side policy BEFORE restoration.
 *  3. Restore ONLY valid, unexpired placeholders owned by the current request and authenticated user.
 *  4. Leave unknown, forged, expired, tampered, cross-request, or cross-user placeholders unresolved.
 *  5. Fail safely without returning an uninspected provider response if inspection errors.
 */
@Component
public class ResponseGuard {

    public record RestorationEvent(
            String placeholder,
            String status,
            boolean restored,
            EntityCategory category
    ) {}

    public record ResponseGuardResult(
            boolean delivered,
            String status,
            String finalResponse,
            int responseLeaksCaught,
            int restoredCount,
            int rejectedTokenCount,
            List<PolicyDecision> responseDecisions,
            List<RestorationEvent> restorationEvents
    ) {
        public ResponseGuardResult {
            responseDecisions = List.copyOf(responseDecisions);
            restorationEvents = List.copyOf(restorationEvents);
        }
    }

    private final DetectionEngine detectionEngine;
    private final PolicyEngine policyEngine;

    public ResponseGuard(DetectionEngine detectionEngine, PolicyEngine policyEngine) {
        this.detectionEngine = detectionEngine;
        this.policyEngine = policyEngine;
    }

    public ResponseGuardResult inspectAndRestore(
            String rawProviderResponse,
            String requestId,
            long userId,
            PolicyRuleSnapshot policySnapshot,
            TokenVault tokenVault,
            int maxResponseChars
    ) {
        try {
            if (rawProviderResponse == null) {
                return new ResponseGuardResult(true, "RESPONSE_EMPTY", "", 0, 0, 0, List.of(), List.of());
            }
            if (rawProviderResponse.length() > maxResponseChars) {
                return new ResponseGuardResult(
                        false,
                        "RESPONSE_REJECTED_SIZE_LIMIT",
                        "[Protectial Response Guard] Provider response exceeded the configured size limit and was withheld.",
                        0, 0, 0, List.of(), List.of()
                );
            }

            // Step 1: Detect sensitive content in provider output BEFORE any token restoration.
            // Ignore HIGH_ENTROPY_CANDIDATE hits ONLY when they lie strictly inside a typed placeholder syntax
            // (so placeholders proceed to strict TokenVault ownership verification instead of self-triggering).
            List<int[]> placeholderSpans = new ArrayList<>();
            Matcher phSpanMatcher = TokenVault.PLACEHOLDER_PATTERN.matcher(rawProviderResponse);
            while (phSpanMatcher.find()) {
                placeholderSpans.add(new int[]{phSpanMatcher.start(), phSpanMatcher.end()});
            }
            DetectionResult detectionResult = detectionEngine.detect(
                    rawProviderResponse,
                    DetectionConfig.fullEngine(),
                    policySnapshot.restrictedTerms()
            );
            var filteredDetections = detectionResult.detections().stream()
                    .filter(d -> d.category() != EntityCategory.HIGH_ENTROPY_CANDIDATE
                            || !isInsideSpan(d.startOffset(), d.endOffset(), placeholderSpans))
                    .toList();
            PolicyEvaluationResult eval = policyEngine.evaluate(filteredDetections, policySnapshot);

            if (eval.overallAction() == PolicyAction.BLOCK) {
                return new ResponseGuardResult(
                        false,
                        "RESPONSE_BLOCKED_BY_POLICY",
                        "[Protectial Response Guard] Provider response was blocked because it contained policy-restricted sensitive content.",
                        eval.blockedCount() + eval.maskedCount(),
                        0,
                        0,
                        eval.decisions(),
                        List.of()
                );
            }

            // Step 2: Apply non-restorable redaction markers for any MASK findings in the response
            String redactedResponse = rawProviderResponse;
            int leaksCaught = 0;
            if (eval.maskedCount() > 0) {
                redactedResponse = applyNonRestorableRedactions(rawProviderResponse, eval.decisions());
                leaksCaught = eval.maskedCount();
            }

            // Step 3: Restore ONLY valid current-request, current-user, unexpired placeholders
            List<RestorationEvent> events = new ArrayList<>();
            int restoredCount = 0;
            int rejectedCount = 0;
            Matcher matcher = TokenVault.PLACEHOLDER_PATTERN.matcher(redactedResponse);
            StringBuilder restoredBuilder = new StringBuilder();
            while (matcher.find()) {
                String placeholder = matcher.group();
                RestoreResult rr = tokenVault.restore(placeholder, requestId, userId);
                events.add(new RestorationEvent(placeholder, rr.status(), rr.restored(), rr.category()));
                if (rr.restored()) {
                    matcher.appendReplacement(restoredBuilder, Matcher.quoteReplacement(rr.value()));
                    restoredCount++;
                } else {
                    // Leave unknown/forged/expired/foreign placeholders unresolved
                    matcher.appendReplacement(restoredBuilder, Matcher.quoteReplacement(placeholder));
                    rejectedCount++;
                }
            }
            matcher.appendTail(restoredBuilder);

            String status;
            if (leaksCaught > 0) {
                status = "RESPONSE_MASKED_LEAK_CAUGHT";
            } else if (rejectedCount > 0) {
                status = "RESPONSE_UNRESOLVED_PLACEHOLDERS";
            } else if (restoredCount > 0) {
                status = "RESPONSE_INSPECTED_AND_RESTORED";
            } else {
                status = "RESPONSE_INSPECTED_CLEAN";
            }

            return new ResponseGuardResult(
                    true,
                    status,
                    restoredBuilder.toString(),
                    leaksCaught,
                    restoredCount,
                    rejectedCount,
                    eval.decisions(),
                    events
            );
        } catch (RuntimeException ex) {
            // Fail safely (Section 7.3): never return an uninspected provider response
            return new ResponseGuardResult(
                    false,
                    "RESPONSE_GUARD_FAILURE",
                    "[Protectial Response Guard] Response inspection failed safely. Output was withheld.",
                    0, 0, 0, List.of(), List.of()
            );
        }
    }

    private boolean isInsideSpan(int start, int end, List<int[]> spans) {
        for (int[] s : spans) {
            if (start >= s[0] && end <= s[1]) {
                return true;
            }
        }
        return false;
    }

    private String applyNonRestorableRedactions(String input, List<PolicyDecision> decisions) {
        List<PolicyDecision> maskDecisions = decisions.stream()
                .filter(d -> d.action() == PolicyAction.MASK)
                .sorted(Comparator.comparingInt(PolicyDecision::startOffset).reversed())
                .toList();
        StringBuilder sb = new StringBuilder(input);
        for (PolicyDecision d : maskDecisions) {
            String marker = "[REDACTED_" + d.primaryCategory().name() + "]";
            sb.replace(d.startOffset(), d.endOffset(), marker);
        }
        return sb.toString();
    }
}
