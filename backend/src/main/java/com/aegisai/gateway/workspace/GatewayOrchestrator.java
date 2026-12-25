package com.aegisai.gateway.workspace;

import com.aegisai.gateway.audit.AuditHmacService;
import com.aegisai.gateway.audit.AuditService;
import com.aegisai.gateway.audit.AuditService.AuditRecordInput;
import com.aegisai.gateway.common.EntityCategory;
import com.aegisai.gateway.common.PolicyAction;
import com.aegisai.gateway.detection.DetectionConfig;
import com.aegisai.gateway.detection.DetectionEngine;
import com.aegisai.gateway.detection.DetectionResult;
import com.aegisai.gateway.policy.PolicyDecision;
import com.aegisai.gateway.policy.PolicyEngine;
import com.aegisai.gateway.policy.PolicyEvaluationResult;
import com.aegisai.gateway.policy.PolicyRuleSnapshot;
import com.aegisai.gateway.policy.PolicyService;
import com.aegisai.gateway.provider.AiProvider;
import com.aegisai.gateway.provider.FixtureMode;
import com.aegisai.gateway.provider.ProviderRequest;
import com.aegisai.gateway.provider.ProviderResponse;
import com.aegisai.gateway.security.EgressGuard;
import com.aegisai.gateway.security.EgressGuard.EgressCheckResult;
import com.aegisai.gateway.security.ResponseGuard;
import com.aegisai.gateway.security.ResponseGuard.ResponseGuardResult;
import com.aegisai.gateway.security.ResponseGuard.RestorationEvent;
import com.aegisai.gateway.tokenization.TokenVault;
import com.aegisai.gateway.tokenization.TokenVault.TokenEntryMeta;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

/**
 * Coordinates the 15-step per-request security pipeline (Sections 7.1 & 7.2).
 * Fail-closed on outbound errors; fail-safe on response-guard errors.
 * Never logs raw prompts, original PII, secrets, or provider responses.
 */
@Service
public class GatewayOrchestrator {

    private static final Logger log = LoggerFactory.getLogger(GatewayOrchestrator.class);

    public record DecisionSummary(
            EntityCategory category,
            int startOffset,
            int endOffset,
            int spanLength,
            PolicyAction action,
            String displayOrdinal,
            String placeholder,
            String validatorStatus,
            String normalizationEvidence,
            String reason,
            int overlapMatchCount
    ) {}

    public record GatewayResult(
            String requestId,
            String verdict,
            String providerMode,
            boolean providerInvoked,
            String sanitizedPrompt,
            String serializedOutboundPayload,
            boolean egressPassed,
            String egressStatus,
            int knownOriginalsLeaked,
            String responseStatus,
            int responseLeaksCaught,
            String finalResponse,
            int tokenisedCount,
            int restoredCount,
            int rejectedTokenCount,
            long detectorLatencyMs,
            long gatewayLatencyMs,
            long endToEndLatencyMs,
            String promptHmacDigest,
            List<DecisionSummary> outboundDecisions,
            List<PolicyDecision> responseDecisions,
            List<RestorationEvent> restorationEvents
    ) {}

    public record GatewayExecutionOptions(
            PolicyRuleSnapshot policySnapshotOverride,
            TokenVault vaultOverride,
            FixtureMode fixtureMode,
            boolean persistAudit,
            boolean injectSanitizationDefectForTest,
            boolean simulateExpiredTokenBeforeRestoreForTest
    ) {
        public static GatewayExecutionOptions standard() {
            return new GatewayExecutionOptions(null, null, FixtureMode.NORMAL, true, false, false);
        }
    }

    private final DetectionEngine detectionEngine;
    private final PolicyEngine policyEngine;
    private final PolicyService policyService;
    private final TokenVault defaultVault;
    private final EgressGuard egressGuard;
    private final ResponseGuard responseGuard;
    private final AiProvider aiProvider;
    private final AuditService auditService;
    private final AuditHmacService hmacService;
    private final int maxPromptChars;
    private final int maxResponseChars;

    public GatewayOrchestrator(
            DetectionEngine detectionEngine,
            PolicyEngine policyEngine,
            PolicyService policyService,
            TokenVault defaultVault,
            EgressGuard egressGuard,
            ResponseGuard responseGuard,
            AiProvider aiProvider,
            AuditService auditService,
            AuditHmacService hmacService,
            @Value("${aegis.gateway.max-prompt-chars:8000}") int maxPromptChars,
            @Value("${aegis.gateway.max-response-chars:16000}") int maxResponseChars
    ) {
        this.detectionEngine = detectionEngine;
        this.policyEngine = policyEngine;
        this.policyService = policyService;
        this.defaultVault = defaultVault;
        this.egressGuard = egressGuard;
        this.responseGuard = responseGuard;
        this.aiProvider = aiProvider;
        this.auditService = auditService;
        this.hmacService = hmacService;
        this.maxPromptChars = maxPromptChars;
        this.maxResponseChars = maxResponseChars;
    }

    public GatewayResult processPrompt(long userId, String username, String userRole, String prompt) {
        return processPrompt(userId, username, userRole, prompt, GatewayExecutionOptions.standard());
    }

    public GatewayResult processPrompt(
            long userId,
            String username,
            String userRole,
            String prompt,
            GatewayExecutionOptions options
    ) {
        long requestStartNanos = System.nanoTime();
        String requestId = "req-" + UUID.randomUUID();
        String safePrompt = prompt == null ? "" : prompt;

        if (safePrompt.isBlank()) {
            throw new IllegalArgumentException("Prompt must not be empty");
        }
        if (safePrompt.length() > maxPromptChars) {
            throw new IllegalArgumentException("Prompt exceeds maximum allowed length of " + maxPromptChars + " characters");
        }

        TokenVault vault = options.vaultOverride() != null ? options.vaultOverride() : defaultVault;
        FixtureMode fixtureMode = options.fixtureMode() != null ? options.fixtureMode() : FixtureMode.NORMAL;
        String promptDigest = hmacService.computeDigestHex(safePrompt);

        try {
            // Fail closed if policy loading fails
            PolicyRuleSnapshot snapshot = options.policySnapshotOverride() != null
                    ? options.policySnapshotOverride()
                    : policyService.loadCurrentSnapshot();

            // Steps 3-4: Normalise & detect
            DetectionResult detectionResult = detectionEngine.detect(
                    safePrompt, DetectionConfig.fullEngine(), snapshot.restrictedTerms()
            );

            // Step 5: Deterministic overlap resolution & policy evaluation
            PolicyEvaluationResult eval = policyEngine.evaluate(detectionResult.detections(), snapshot);

            // Step 6: BLOCK short-circuits before tokenisation & provider invocation
            if (eval.overallAction() == PolicyAction.BLOCK) {
                long e2eMs = elapsedMs(requestStartNanos);
                long detMs = nanosToMs(detectionResult.detectorLatencyNanos());
                List<DecisionSummary> summaries = buildBlockOrAllowSummaries(eval.decisions());
                if (options.persistAudit()) {
                    auditService.record(new AuditRecordInput(
                            requestId, userId, username, userRole, aiProvider.mode(), false,
                            eval.decisions(), "BLOCK", "BLOCKED_PRE_PROVIDER", "NOT_INVOKED",
                            0, 0, 0, e2eMs, promptDigest, null
                    ));
                }
                log.info("Gateway BLOCK [requestId={}, detections={}, latencyMs={}]",
                        requestId, eval.decisions().size(), e2eMs);
                return new GatewayResult(
                        requestId, "BLOCK", aiProvider.mode(), false,
                        "[Blocked before provider invocation — no outbound payload prepared]",
                        "", true, "BLOCKED_PRE_PROVIDER", 0,
                        "NOT_INVOKED", 0,
                        "[Protectial Gateway] Request blocked by policy before calling the AI provider. "
                                + "Detected " + eval.blockedCount() + " blocking finding(s).",
                        0, 0, 0, detMs, e2eMs, e2eMs, promptDigest,
                        summaries, List.of(), List.of()
                );
            }

            // Step 7: Request-scoped encrypted tokenisation for MASK spans (consistent for repeated values)
            Map<String, TokenEntryMeta> tokenCache = new HashMap<>();
            Map<EntityCategory, Integer> ordinalCounters = new EnumMap<>(EntityCategory.class);
            Map<Integer, TokenEntryMeta> decisionTokens = new HashMap<>();
            List<String> protectedOriginals = new ArrayList<>();

            List<PolicyDecision> sortedDecisions = eval.decisions().stream()
                    .sorted(Comparator.comparingInt(PolicyDecision::startOffset))
                    .toList();

            int maskCount = 0;
            for (int i = 0; i < sortedDecisions.size(); i++) {
                PolicyDecision d = sortedDecisions.get(i);
                if (d.action() != PolicyAction.MASK) {
                    continue;
                }
                String originalValue = safePrompt.substring(d.startOffset(), d.endOffset());
                protectedOriginals.add(originalValue);
                if (options.injectSanitizationDefectForTest() && maskCount == 0) {
                    // Test-only injected defect to prove EgressGuard halts surviving protected values
                    maskCount++;
                    continue;
                }
                String cacheKey = d.primaryCategory().name() + "|" + originalValue;
                TokenEntryMeta meta = tokenCache.computeIfAbsent(cacheKey, k -> {
                    int nextOrd = ordinalCounters.merge(d.primaryCategory(), 1, Integer::sum);
                    String displayOrd = d.primaryCategory().name() + "_" + nextOrd;
                    return vault.store(requestId, userId, d.primaryCategory(), originalValue, displayOrd);
                });
                decisionTokens.put(i, meta);
                maskCount++;
            }

            String sanitizedPrompt = buildSanitizedPrompt(safePrompt, sortedDecisions, decisionTokens);
            List<DecisionSummary> summaries = buildSummaries(sortedDecisions, decisionTokens);
            boolean permitAllowExposure = snapshot.forcedOverrideAction() == PolicyAction.ALLOW
                    || (eval.maskedCount() == 0 && eval.allowedCount() > 0 && eval.blockedCount() == 0);

            // Step 8-9: Final serialised egress verification BEFORE calling the provider
            java.util.Set<String> issuedPlaceholders = new java.util.HashSet<>();
            for (TokenEntryMeta meta : tokenCache.values()) {
                issuedPlaceholders.add(meta.placeholder());
            }
            EgressCheckResult egressResult = egressGuard.verify(
                    requestId, sanitizedPrompt, protectedOriginals, issuedPlaceholders, snapshot, permitAllowExposure
            );
            long gatewayPreCallMs = elapsedMs(requestStartNanos);

            if (!egressResult.passed()) {
                vault.purgeRequest(requestId);
                long e2eMs = elapsedMs(requestStartNanos);
                if (options.persistAudit()) {
                    auditService.record(new AuditRecordInput(
                            requestId, userId, username, userRole, aiProvider.mode(), false,
                            sortedDecisions, "ERROR", egressResult.status(), "NOT_INVOKED",
                            0, tokenCache.size(), 0, e2eMs, promptDigest, "EGRESS_GUARD_FAILURE"
                    ));
                }
                log.warn("Gateway EGRESS_FAIL [requestId={}, status={}, leaked={}, residual={}]",
                        requestId, egressResult.status(), egressResult.knownOriginalsLeaked(), egressResult.residualDetections());
                return new GatewayResult(
                        requestId, "ERROR", aiProvider.mode(), false,
                        "[Withheld by Egress Guard]",
                        egressResult.serializedPayload().isEmpty() ? "" : "[REDACTED_FAILED_PAYLOAD]",
                        false, egressResult.status(), egressResult.knownOriginalsLeaked(),
                        "NOT_INVOKED", 0,
                        "[Protectial Egress Guard] Transmission halted because a protected value or residual sensitive entity survived sanitisation.",
                        tokenCache.size(), 0, 0,
                        nanosToMs(detectionResult.detectorLatencyNanos()), gatewayPreCallMs, e2eMs,
                        promptDigest, summaries, List.of(), List.of()
                );
            }

            // Step 10: Invoke deterministic provider adapter (MockLLM)
            ProviderResponse providerResponse = aiProvider.generate(
                    new ProviderRequest(requestId, sanitizedPrompt, fixtureMode)
            );

            // Optional test hook for Canary C-08 (purges/expires request mapping before restoration)
            if (options.simulateExpiredTokenBeforeRestoreForTest()) {
                vault.purgeRequest(requestId);
            }

            // Steps 11-14: Response inspection BEFORE authorised request-scoped restoration
            ResponseGuardResult respResult = responseGuard.inspectAndRestore(
                    providerResponse.content(), requestId, userId, snapshot, vault, maxResponseChars
            );

            String verdict;
            if (!respResult.delivered()) {
                verdict = "BLOCK";
            } else if (eval.maskedCount() > 0 || respResult.responseLeaksCaught() > 0) {
                verdict = "MASK";
            } else {
                verdict = "ALLOW";
            }

            long e2eMs = elapsedMs(requestStartNanos);
            if (options.persistAudit()) {
                auditService.record(new AuditRecordInput(
                        requestId, userId, username, userRole, providerResponse.providerMode(), true,
                        sortedDecisions, verdict, egressResult.status(), respResult.status(),
                        respResult.responseLeaksCaught(), tokenCache.size(), respResult.restoredCount(),
                        e2eMs, promptDigest, respResult.delivered() ? null : respResult.status()
                ));
            }

            return new GatewayResult(
                    requestId, verdict, providerResponse.providerMode(), true,
                    sanitizedPrompt, egressResult.serializedPayload(),
                    true, egressResult.status(), 0,
                    respResult.status(), respResult.responseLeaksCaught(),
                    respResult.finalResponse(),
                    tokenCache.size(), respResult.restoredCount(), respResult.rejectedTokenCount(),
                    nanosToMs(detectionResult.detectorLatencyNanos()),
                    gatewayPreCallMs,
                    e2eMs,
                    promptDigest,
                    summaries,
                    respResult.responseDecisions(),
                    respResult.restorationEvents()
            );
        } catch (IllegalArgumentException ex) {
            throw ex;
        } catch (RuntimeException ex) {
            vault.purgeRequest(requestId);
            long e2eMs = elapsedMs(requestStartNanos);
            log.error("Gateway fail-closed error [requestId={}, type={}]", requestId, ex.getClass().getSimpleName());
            if (options.persistAudit()) {
                try {
                    auditService.record(new AuditRecordInput(
                            requestId, userId, username, userRole, aiProvider.mode(), false,
                            List.of(), "ERROR", "FAIL_CLOSED_ERROR", "NOT_INVOKED",
                            0, 0, 0, e2eMs, promptDigest, "GATEWAY_FAIL_CLOSED"
                    ));
                } catch (RuntimeException ignored) {
                    // Preserve safe fail-closed response even if DB audit write fails
                }
            }
            return new GatewayResult(
                    requestId, "ERROR", aiProvider.mode(), false,
                    "[Withheld — fail-closed]", "",
                    false, "FAIL_CLOSED_ERROR", 0,
                    "NOT_INVOKED", 0,
                    "[Protectial Gateway] Request failed closed because a required security control was unavailable.",
                    0, 0, 0, 0, e2eMs, e2eMs, promptDigest,
                    List.of(), List.of(), List.of()
            );
        }
    }

    private String buildSanitizedPrompt(
            String original,
            List<PolicyDecision> sortedDecisions,
            Map<Integer, TokenEntryMeta> decisionTokens
    ) {
        StringBuilder sb = new StringBuilder(original);
        // Apply replacements in reverse offset order so earlier indices remain exact
        for (int i = sortedDecisions.size() - 1; i >= 0; i--) {
            PolicyDecision d = sortedDecisions.get(i);
            TokenEntryMeta meta = decisionTokens.get(i);
            if (d.action() == PolicyAction.MASK && meta != null) {
                sb.replace(d.startOffset(), d.endOffset(), meta.placeholder());
            }
        }
        return sb.toString();
    }

    private List<DecisionSummary> buildSummaries(
            List<PolicyDecision> sortedDecisions,
            Map<Integer, TokenEntryMeta> decisionTokens
    ) {
        List<DecisionSummary> list = new ArrayList<>(sortedDecisions.size());
        for (int i = 0; i < sortedDecisions.size(); i++) {
            PolicyDecision d = sortedDecisions.get(i);
            TokenEntryMeta meta = decisionTokens.get(i);
            list.add(new DecisionSummary(
                    d.primaryCategory(),
                    d.startOffset(),
                    d.endOffset(),
                    d.endOffset() - d.startOffset(),
                    d.action(),
                    meta == null ? null : meta.displayOrdinal(),
                    meta == null ? null : meta.placeholder(),
                    d.validatorStatus(),
                    d.normalizationEvidence(),
                    d.reason(),
                    d.evidence().size()
            ));
        }
        return list;
    }

    private List<DecisionSummary> buildBlockOrAllowSummaries(List<PolicyDecision> decisions) {
        return decisions.stream()
                .map(d -> new DecisionSummary(
                        d.primaryCategory(),
                        d.startOffset(),
                        d.endOffset(),
                        d.endOffset() - d.startOffset(),
                        d.action(),
                        null, null,
                        d.validatorStatus(),
                        d.normalizationEvidence(),
                        d.reason(),
                        d.evidence().size()
                ))
                .toList();
    }

    private static long elapsedMs(long startNanos) {
        return Math.max(0L, (System.nanoTime() - startNanos) / 1_000_000L);
    }

    private static long nanosToMs(long nanos) {
        return Math.max(0L, Math.round(nanos / 1_000_000.0));
    }
}
