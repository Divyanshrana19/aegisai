package com.aegisai.gateway.canary;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.aegisai.gateway.audit.AuditEventEntity;
import com.aegisai.gateway.audit.AuditEventRepository;
import com.aegisai.gateway.audit.AuditHmacService;
import com.aegisai.gateway.audit.AuditService;
import com.aegisai.gateway.canary.CanaryService.CanaryExecutionResult;
import com.aegisai.gateway.canary.CanaryService.PolicyReplayOutcome;
import com.aegisai.gateway.canary.CanaryService.PolicyReplayResponse;
import com.aegisai.gateway.common.PolicyAction;
import com.aegisai.gateway.detection.DetectionEngine;
import com.aegisai.gateway.detection.RestrictedTermRule;
import com.aegisai.gateway.policy.PolicyEngine;
import com.aegisai.gateway.policy.PolicyRuleSnapshot;
import com.aegisai.gateway.policy.PolicyService;
import com.aegisai.gateway.policy.TermMatchMode;
import com.aegisai.gateway.provider.MockLlmProvider;
import com.aegisai.gateway.security.EgressGuard;
import com.aegisai.gateway.security.ResponseGuard;
import com.aegisai.gateway.tokenization.TokenVault;
import com.aegisai.gateway.workspace.GatewayOrchestrator;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.security.SecureRandom;
import java.time.Clock;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class CanaryLabTest {

    private CanaryService canaryService;
    private List<CanaryRunEntity> savedRuns;

    private static byte[] randomKey() {
        byte[] b = new byte[32];
        new SecureRandom().nextBytes(b);
        return b;
    }

    @BeforeEach
    void setUp() {
        ObjectMapper mapper = new ObjectMapper();
        DetectionEngine detectionEngine = new DetectionEngine();
        PolicyEngine policyEngine = new PolicyEngine();
        PolicyService policyService = mock(PolicyService.class);
        List<RestrictedTermRule> terms = List.of(
                new RestrictedTermRule(1L, "PROJECT_GARUDA_SECRET", TermMatchMode.EXACT, PolicyAction.BLOCK, true, "Codename")
        );
        when(policyService.loadCurrentSnapshot()).thenReturn(PolicyRuleSnapshot.defaultAcademicBaseline(terms));

        TokenVault vault = new TokenVault(randomKey(), 300, Clock.systemUTC());
        AuditHmacService hmacService = new AuditHmacService(randomKey());
        MockLlmProvider provider = new MockLlmProvider();
        AuditEventRepository auditRepo = mock(AuditEventRepository.class);
        when(auditRepo.save(any(AuditEventEntity.class))).thenAnswer(inv -> inv.getArgument(0));
        AuditService auditService = new AuditService(auditRepo, mapper);

        CanaryRunRepository canaryRepo = mock(CanaryRunRepository.class);
        savedRuns = new ArrayList<>();
        when(canaryRepo.save(any(CanaryRunEntity.class))).thenAnswer(inv -> {
            CanaryRunEntity e = inv.getArgument(0);
            savedRuns.add(e);
            return e;
        });

        GatewayOrchestrator orchestrator = new GatewayOrchestrator(
                detectionEngine, policyEngine, policyService, vault,
                new EgressGuard(detectionEngine, policyEngine, mapper),
                new ResponseGuard(detectionEngine, policyEngine),
                provider, auditService, hmacService, 8000, 16000
        );

        canaryService = new CanaryService(orchestrator, policyService, provider, canaryRepo, mapper);
    }

    @Test
    void allEightRequiredCanaryScenariosExecuteAndPassThroughRealPipeline() {
        List<CanaryExecutionResult> results = canaryService.runScenarioOrAll(2L, "secadmin", "SECURITY_ADMIN", "ALL");
        assertEquals(8, results.size());
        assertEquals(8, savedRuns.size());

        for (CanaryExecutionResult r : results) {
            assertTrue(r.passed(), r.scenarioId() + " failed: " + r.failureReasons());
            assertEquals("PASS", r.status());
            assertEquals(0, r.protectedOriginalsInPayload(), r.scenarioId() + " leaked outbound canary");
            assertEquals(0, r.responseLeaksObserved(), r.scenarioId() + " leaked response canary");
            assertEquals(6, r.stages().size());
        }

        // Verify persisted canary_runs metadata never stores raw canary strings
        for (CanaryRunEntity run : savedRuns) {
            assertFalse(run.getMetricSummaryJson().contains("aegis_key_"));
            assertFalse(run.getMetricSummaryJson().contains("canary.employee@example.in"));
            assertFalse(run.getMetricSummaryJson().contains("ABCPK4321M"));
            assertFalse(run.getMetricSummaryJson().contains("PROJECT_GARUDA_SECRET"));
        }
    }

    @Test
    void policyReplayProducesDistinctAllowMaskBlockOutcomesUsingMockLlmOnly() {
        PolicyReplayResponse replay = canaryService.replayScenario(2L, "secadmin", "SECURITY_ADMIN", "C-01");
        assertEquals("MOCK_LLM", replay.providerMode());
        assertEquals(3, replay.outcomes().size());

        PolicyReplayOutcome allow = replay.outcomes().get(0);
        PolicyReplayOutcome mask = replay.outcomes().get(1);
        PolicyReplayOutcome block = replay.outcomes().get(2);

        assertEquals("ALLOW", allow.mode());
        assertTrue(allow.label().contains("POLICY_PERMITTED_EXPOSURE"));
        assertTrue(allow.providerInvoked());
        assertTrue(allow.protectedOriginalsInPayload() > 0); // Intentionally exposed under ALLOW

        assertEquals("MASK", mask.mode());
        assertTrue(mask.providerInvoked());
        assertEquals(0, mask.protectedOriginalsInPayload());

        assertEquals("BLOCK", block.mode());
        assertFalse(block.providerInvoked());
        assertEquals(0, block.providerCallDelta());
    }
}
