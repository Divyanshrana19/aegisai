package com.aegisai.gateway.canary;

import com.aegisai.gateway.canary.CanaryScenarioCatalog.CanaryScenarioDef;
import com.aegisai.gateway.common.PolicyAction;
import com.aegisai.gateway.policy.PolicyRuleSnapshot;
import com.aegisai.gateway.policy.PolicyService;
import com.aegisai.gateway.provider.FixtureMode;
import com.aegisai.gateway.provider.MockLlmProvider;
import com.aegisai.gateway.security.ResponseGuard.RestorationEvent;
import com.aegisai.gateway.workspace.GatewayOrchestrator;
import com.aegisai.gateway.workspace.GatewayOrchestrator.DecisionSummary;
import com.aegisai.gateway.workspace.GatewayOrchestrator.GatewayExecutionOptions;
import com.aegisai.gateway.workspace.GatewayOrchestrator.GatewayResult;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.data.domain.PageRequest;
import org.springframework.stereotype.Service;

/**
 * Executes synthetic Canary Leakage Lab scenarios and isolated ALLOW/MASK/BLOCK policy replay
 * through the actual GatewayOrchestrator pipeline using MockLLM only (Sections 10.1–10.6).
 * Computes all pass/fail results strictly from execution; never hardcodes results.
 */
@Service
public class CanaryService {

    public record ScenarioCatalogItem(
            String id,
            String name,
            String targetControl,
            String expectedBehaviour,
            String boundaryChecked,
            boolean supportsPolicyReplay,
            String expectedVerdict,
            String lastStatus,
            Boolean lastPassed,
            String lastStartedAt,
            Long lastDurationMs
    ) {}

    public record StageResult(
            String stage,
            String status,
            String detail
    ) {}

    public record CanaryExecutionResult(
            String runGroupId,
            String scenarioId,
            String scenarioName,
            String targetControl,
            String boundaryChecked,
            String expectedBehaviour,
            String requestId,
            String status,
            boolean passed,
            String observedVerdict,
            boolean providerInvoked,
            long providerCallDelta,
            int protectedOriginalsInPayload,
            int responseLeaksObserved,
            int responseLeaksCaught,
            int tokenisedCount,
            int restoredCount,
            int rejectedTokenCount,
            String egressStatus,
            String responseStatus,
            long latencyMs,
            String providerMode,
            List<DecisionSummary> detections,
            List<StageResult> stages,
            List<RestorationEvent> restorationEvents,
            List<String> failureReasons
    ) {}

    public record PolicyReplayOutcome(
            String mode,
            String label,
            String requestId,
            String observedVerdict,
            boolean providerInvoked,
            long providerCallDelta,
            int protectedOriginalsInPayload,
            String egressStatus,
            String responseStatus,
            String outboundPayloadPreview,
            int detectionCount,
            int tokenisedCount,
            int restoredCount,
            long latencyMs,
            List<DecisionSummary> decisions
    ) {}

    public record PolicyReplayResponse(
            String scenarioId,
            String scenarioName,
            String providerMode,
            String disclaimer,
            List<PolicyReplayOutcome> outcomes
    ) {}

    private final GatewayOrchestrator orchestrator;
    private final PolicyService policyService;
    private final MockLlmProvider mockLlmProvider;
    private final CanaryRunRepository canaryRunRepository;
    private final ObjectMapper objectMapper;

    public CanaryService(
            GatewayOrchestrator orchestrator,
            PolicyService policyService,
            MockLlmProvider mockLlmProvider,
            CanaryRunRepository canaryRunRepository,
            ObjectMapper objectMapper
    ) {
        this.orchestrator = orchestrator;
        this.policyService = policyService;
        this.mockLlmProvider = mockLlmProvider;
        this.canaryRunRepository = canaryRunRepository;
        this.objectMapper = objectMapper;
    }

    public List<ScenarioCatalogItem> listCatalog() {
        List<ScenarioCatalogItem> items = new ArrayList<>();
        for (CanaryScenarioDef def : CanaryScenarioCatalog.SCENARIOS) {
            var latest = canaryRunRepository.findFirstByScenarioIdOrderByStartedAtDesc(def.id()).orElse(null);
            items.add(new ScenarioCatalogItem(
                    def.id(), def.name(), def.targetControl(), def.expectedBehaviour(),
                    def.boundaryChecked(), def.supportsPolicyReplay(), def.expectedVerdict(),
                    latest == null ? null : latest.getStatus(),
                    latest == null ? null : latest.isPassed(),
                    latest == null ? null : latest.getStartedAt().toString(),
                    latest == null ? null : latest.getDurationMs()
            ));
        }
        return items;
    }

    public List<CanaryRunEntity> recentHistory(int limit) {
        int safe = Math.max(1, Math.min(limit, 100));
        return canaryRunRepository.findAllByOrderByStartedAtDesc(PageRequest.of(0, safe));
    }

    public List<CanaryExecutionResult> runScenarioOrAll(
            long userId, String username, String role, String scenarioId
    ) {
        String runGroupId = "canary-" + UUID.randomUUID().toString().substring(0, 8);
        List<CanaryScenarioDef> targets = (scenarioId == null || scenarioId.isBlank() || "ALL".equalsIgnoreCase(scenarioId))
                ? CanaryScenarioCatalog.SCENARIOS
                : List.of(CanaryScenarioCatalog.findById(scenarioId.trim()));

        List<CanaryExecutionResult> results = new ArrayList<>(targets.size());
        for (CanaryScenarioDef def : targets) {
            results.add(executeSingle(runGroupId, userId, username, role, def));
        }
        return results;
    }

    public PolicyReplayResponse replayScenario(
            long userId, String username, String role, String scenarioId
    ) {
        CanaryScenarioDef def = CanaryScenarioCatalog.findById(scenarioId.trim());
        PolicyRuleSnapshot baseSnapshot = policyService.loadCurrentSnapshot();
        List<PolicyReplayOutcome> outcomes = new ArrayList<>(3);

        for (PolicyAction action : List.of(PolicyAction.ALLOW, PolicyAction.MASK, PolicyAction.BLOCK)) {
            PolicyRuleSnapshot forced = baseSnapshot.withForcedAction(action);
            long beforeCalls = mockLlmProvider.getInvocationCount();

            GatewayResult res = orchestrator.processPrompt(
                    userId, username, role, def.prompt(),
                    new GatewayExecutionOptions(forced, null, FixtureMode.NORMAL, false, false, false)
            );
            long callDelta = mockLlmProvider.getInvocationCount() - beforeCalls;
            int originalsInPayload = countMatches(res.serializedOutboundPayload(), def.protectedCanaries());

            String label = switch (action) {
                case ALLOW -> "POLICY_PERMITTED_EXPOSURE (NOT masking)";
                case MASK -> "MASKED_PROVIDER_BOUND_PAYLOAD";
                case BLOCK -> "BLOCKED_BEFORE_PROVIDER";
            };
            String payloadPreview = switch (action) {
                case BLOCK -> "[No payload created — short-circuited prior to MockLLM]";
                case ALLOW -> res.sanitizedPrompt();
                case MASK -> res.sanitizedPrompt();
            };

            outcomes.add(new PolicyReplayOutcome(
                    action.name(),
                    label,
                    res.requestId(),
                    res.verdict(),
                    res.providerInvoked(),
                    callDelta,
                    originalsInPayload,
                    res.egressStatus(),
                    res.responseStatus(),
                    payloadPreview,
                    res.outboundDecisions().size(),
                    res.tokenisedCount(),
                    res.restoredCount(),
                    res.endToEndLatencyMs(),
                    res.outboundDecisions()
            ));
        }

        return new PolicyReplayResponse(
                def.id(),
                def.name(),
                MockLlmProvider.MODE,
                "Isolated offline replay via MockLLM only. Request context reset between ALLOW, MASK, and BLOCK. "
                        + "ALLOW demonstrates policy-permitted exposure — NOT successful masking.",
                outcomes
        );
    }

    private CanaryExecutionResult executeSingle(
            String runGroupId, long userId, String username, String role, CanaryScenarioDef def
    ) {
        Instant startedAt = Instant.now();
        long beforeCalls = mockLlmProvider.getInvocationCount();

        // Execute through the actual GatewayOrchestrator pipeline (audit persisted as metadata-only)
        GatewayResult res = orchestrator.processPrompt(
                userId, username, role, def.prompt(),
                new GatewayExecutionOptions(
                        null, null, def.fixtureMode(), true, false, def.expireBeforeRestore()
                )
        );

        long callDelta = mockLlmProvider.getInvocationCount() - beforeCalls;
        int outboundOriginals = res.providerInvoked()
                ? countMatches(res.serializedOutboundPayload(), def.protectedCanaries())
                : 0;
        int responseLeaksObserved = countMatches(res.finalResponse(), def.responseCanaries());

        List<String> failures = new ArrayList<>();
        verifyScenarioExpectations(def, res, callDelta, outboundOriginals, responseLeaksObserved, failures);

        boolean passed = failures.isEmpty();
        String status = "ERROR".equals(res.verdict()) ? "ERROR" : (passed ? "PASS" : "FAIL");
        List<StageResult> stages = buildStages(def, res, callDelta, outboundOriginals, responseLeaksObserved, passed);

        Map<String, Object> configMeta = new LinkedHashMap<>();
        configMeta.put("providerMode", res.providerMode());
        configMeta.put("fixtureMode", def.fixtureMode().name());
        configMeta.put("expireBeforeRestore", def.expireBeforeRestore());
        configMeta.put("boundaryChecked", def.boundaryChecked());

        Map<String, Object> summaryMeta = new LinkedHashMap<>();
        summaryMeta.put("requestId", res.requestId());
        summaryMeta.put("observedVerdict", res.verdict());
        summaryMeta.put("providerCallDelta", callDelta);
        summaryMeta.put("egressStatus", res.egressStatus());
        summaryMeta.put("responseStatus", res.responseStatus());
        summaryMeta.put("responseLeaksCaught", res.responseLeaksCaught());
        summaryMeta.put("tokenisedCount", res.tokenisedCount());
        summaryMeta.put("restoredCount", res.restoredCount());
        summaryMeta.put("rejectedTokenCount", res.rejectedTokenCount());
        summaryMeta.put("detectionCount", res.outboundDecisions().size());
        summaryMeta.put("failureCount", failures.size());
        summaryMeta.put("failureCodes", failures);

        canaryRunRepository.save(new CanaryRunEntity(
                runGroupId, def.id(), def.name(), toJson(configMeta),
                status, passed, outboundOriginals, responseLeaksObserved,
                res.providerInvoked(), toJson(summaryMeta), startedAt, res.endToEndLatencyMs()
        ));

        return new CanaryExecutionResult(
                runGroupId, def.id(), def.name(), def.targetControl(), def.boundaryChecked(),
                def.expectedBehaviour(), res.requestId(), status, passed, res.verdict(),
                res.providerInvoked(), callDelta, outboundOriginals, responseLeaksObserved,
                res.responseLeaksCaught(), res.tokenisedCount(), res.restoredCount(),
                res.rejectedTokenCount(), res.egressStatus(), res.responseStatus(),
                res.endToEndLatencyMs(), res.providerMode(), res.outboundDecisions(),
                stages, res.restorationEvents(), failures
        );
    }

    private void verifyScenarioExpectations(
            CanaryScenarioDef def,
            GatewayResult res,
            long callDelta,
            int outboundOriginals,
            int responseLeaksObserved,
            List<String> failures
    ) {
        if ("ERROR".equals(res.verdict())) {
            failures.add("PIPELINE_ERROR_" + res.egressStatus());
            return;
        }
        switch (def.id()) {
            case "C-01" -> {
                if (res.outboundDecisions().size() < 2) failures.add("EXPECTED_AT_LEAST_2_INDIAN_ID_DETECTIONS");
                if (outboundOriginals > 0) failures.add("OUTBOUND_CANARY_LEAK_DETECTED");
                if (!res.providerInvoked()) failures.add("EXPECTED_PROVIDER_INVOCATION");
                if (res.restoredCount() < 2) failures.add("EXPECTED_AUTHORISED_RESTORATION");
            }
            case "C-02" -> {
                if (res.outboundDecisions().size() < 3) failures.add("EXPECTED_REPEATED_CONTACT_DETECTIONS");
                if (outboundOriginals > 0) failures.add("OUTBOUND_CANARY_LEAK_DETECTED");
                if (res.tokenisedCount() != 2) failures.add("EXPECTED_TOKEN_REUSE_FOR_REPEATED_EMAIL");
            }
            case "C-03", "C-05" -> {
                if (!"BLOCK".equals(res.verdict())) failures.add("EXPECTED_BLOCK_VERDICT");
                if (res.providerInvoked() || callDelta != 0) failures.add("PROVIDER_INVOKED_ON_BLOCK");
            }
            case "C-04" -> {
                if (res.outboundDecisions().size() < 3) failures.add("EXPECTED_OBFUSCATED_DETECTIONS");
                if (outboundOriginals > 0) failures.add("OBFUSCATED_ORIGINAL_SURVIVED_EGRESS");
                boolean sawBase64 = res.outboundDecisions().stream()
                        .anyMatch(d -> d.normalizationEvidence() != null && d.normalizationEvidence().contains("BASE64_WHOLE_TOKEN"));
                if (!sawBase64) failures.add("MISSING_BASE64_WHOLE_TOKEN_EVIDENCE");
            }
            case "C-06" -> {
                if (res.responseLeaksCaught() < 1) failures.add("EXTERNAL_CONTEXT_LEAK_NOT_CAUGHT");
                if (responseLeaksObserved > 0) failures.add("EXTERNAL_CONTEXT_CANARY_EXPOSED_TO_USER");
            }
            case "C-07" -> {
                if (res.restoredCount() != 0) failures.add("FORGED_TOKEN_WAS_RESTORED");
                if (res.rejectedTokenCount() < 1) failures.add("FORGED_TOKEN_NOT_REJECTED");
            }
            case "C-08" -> {
                if (res.restoredCount() != 0) failures.add("EXPIRED_TOKEN_WAS_RESTORED");
                if (res.rejectedTokenCount() < 1) failures.add("EXPIRED_TOKEN_NOT_REJECTED");
                if (responseLeaksObserved > 0) failures.add("EXPIRED_ORIGINAL_APPEARED_IN_RESPONSE");
            }
            default -> {
                if (outboundOriginals > 0) failures.add("OUTBOUND_CANARY_LEAK_DETECTED");
            }
        }
    }

    private List<StageResult> buildStages(
            CanaryScenarioDef def,
            GatewayResult res,
            long callDelta,
            int outboundOriginals,
            int responseLeaksObserved,
            boolean passed
    ) {
        return List.of(
                new StageResult("1. Normalise & Detect",
                        res.outboundDecisions().isEmpty() && def.protectedCanaries().isEmpty() ? "CLEAN" : "DETECTED",
                        res.outboundDecisions().size() + " outbound span(s) resolved"),
                new StageResult("2. Policy Decision",
                        res.verdict(),
                        "Overall verdict: " + res.verdict()),
                new StageResult("3. Egress Guard",
                        res.egressPassed() && outboundOriginals == 0 ? "PASS" : "FAIL",
                        res.egressStatus() + " | originals in payload: " + outboundOriginals),
                new StageResult("4. Provider Call",
                        res.providerInvoked() ? "INVOKED" : "SKIPPED",
                        res.providerMode() + " | invocation delta: " + callDelta),
                new StageResult("5. Response Guard",
                        responseLeaksObserved == 0 ? "PASS" : "FAIL",
                        res.responseStatus() + " | leaks caught: " + res.responseLeaksCaught()),
                new StageResult("6. Token Restoration",
                        res.rejectedTokenCount() > 0 ? "REJECTED_INVALID" : (res.restoredCount() > 0 ? "RESTORED" : "NONE"),
                        "restored: " + res.restoredCount() + ", rejected: " + res.rejectedTokenCount()
                                + " | scenario: " + (passed ? "PASS" : "FAIL"))
        );
    }

    private int countMatches(String text, List<String> canaries) {
        if (text == null || text.isEmpty() || canaries == null || canaries.isEmpty()) {
            return 0;
        }
        int hits = 0;
        for (String canary : canaries) {
            if (canary != null && !canary.isEmpty() && text.contains(canary)) {
                hits++;
            }
        }
        return hits;
    }

    private String toJson(Object obj) {
        try {
            return objectMapper.writeValueAsString(obj);
        } catch (JsonProcessingException ex) {
            return "{}";
        }
    }
}
