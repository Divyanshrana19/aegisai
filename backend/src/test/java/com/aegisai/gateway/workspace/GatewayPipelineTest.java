package com.aegisai.gateway.workspace;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.aegisai.gateway.audit.AuditEventEntity;
import com.aegisai.gateway.audit.AuditEventRepository;
import com.aegisai.gateway.audit.AuditHmacService;
import com.aegisai.gateway.audit.AuditService;
import com.aegisai.gateway.common.PolicyAction;
import com.aegisai.gateway.detection.Checksums;
import com.aegisai.gateway.detection.DetectionEngine;
import com.aegisai.gateway.detection.RestrictedTermRule;
import com.aegisai.gateway.policy.PolicyEngine;
import com.aegisai.gateway.policy.PolicyRuleSnapshot;
import com.aegisai.gateway.policy.PolicyService;
import com.aegisai.gateway.policy.TermMatchMode;
import com.aegisai.gateway.provider.ExternalContextFixture;
import com.aegisai.gateway.provider.FixtureMode;
import com.aegisai.gateway.provider.MockLlmProvider;
import com.aegisai.gateway.security.EgressGuard;
import com.aegisai.gateway.security.ResponseGuard;
import com.aegisai.gateway.tokenization.TokenVault;
import com.aegisai.gateway.workspace.GatewayOrchestrator.GatewayExecutionOptions;
import com.aegisai.gateway.workspace.GatewayOrchestrator.GatewayResult;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.security.SecureRandom;
import java.time.Clock;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class GatewayPipelineTest {

    private DetectionEngine detectionEngine;
    private PolicyEngine policyEngine;
    private PolicyService policyService;
    private TokenVault vault;
    private MockLlmProvider provider;
    private AuditEventRepository auditRepo;
    private AuditService auditService;
    private AuditHmacService hmacService;
    private GatewayOrchestrator orchestrator;
    private AtomicReference<AuditEventEntity> lastSavedAudit;

    private static final List<RestrictedTermRule> TERMS = List.of(
            new RestrictedTermRule(1L, "PROJECT_GARUDA_SECRET", TermMatchMode.EXACT, PolicyAction.BLOCK, true, "Codename")
    );

    private static byte[] randomKey() {
        byte[] b = new byte[32];
        new SecureRandom().nextBytes(b);
        return b;
    }

    @BeforeEach
    void setup() {
        ObjectMapper mapper = new ObjectMapper();
        detectionEngine = new DetectionEngine();
        policyEngine = new PolicyEngine();
        policyService = mock(PolicyService.class);
        when(policyService.loadCurrentSnapshot()).thenReturn(PolicyRuleSnapshot.defaultAcademicBaseline(TERMS));

        byte[] vaultKey = randomKey();
        byte[] hmacKey = randomKey();
        vault = new TokenVault(vaultKey, 300, Clock.systemUTC());
        hmacService = new AuditHmacService(hmacKey);
        provider = new MockLlmProvider();
        auditRepo = mock(AuditEventRepository.class);
        lastSavedAudit = new AtomicReference<>();
        when(auditRepo.save(any(AuditEventEntity.class))).thenAnswer(inv -> {
            AuditEventEntity e = inv.getArgument(0);
            lastSavedAudit.set(e);
            return e;
        });
        auditService = new AuditService(auditRepo, mapper);

        orchestrator = new GatewayOrchestrator(
                detectionEngine, policyEngine, policyService, vault,
                new EgressGuard(detectionEngine, policyEngine, mapper),
                new ResponseGuard(detectionEngine, policyEngine),
                provider, auditService, hmacService, 8000, 16000
        );
    }

    @Test
    void cleanPromptPassesAndInvokesProviderAndRecordsMetadataOnlyAudit() {
        long before = provider.getInvocationCount();
        String prompt = "Draft a polite agenda for the quarterly engineering sync.";
        GatewayResult res = orchestrator.processPrompt(1L, "employee", "EMPLOYEE", prompt);

        assertEquals("ALLOW", res.verdict());
        assertTrue(res.providerInvoked());
        assertEquals(before + 1, provider.getInvocationCount());
        assertTrue(res.egressPassed());
        assertEquals("RESPONSE_INSPECTED_CLEAN", res.responseStatus());

        AuditEventEntity saved = lastSavedAudit.get();
        assertEquals("ALLOW", saved.getFinalVerdict());
        assertEquals(64, saved.getPromptHmacDigest().length());
        assertNotEquals(prompt, saved.getPromptHmacDigest());
        assertFalse(saved.getPolicyDecisionsJson().contains("quarterly"));
    }

    @Test
    void maskEntityIsAbsentFromOutboundPayloadReusedForRepeatsAndRestoredAfterInspection() {
        String rawAadhaar = "49123456789" + Checksums.computeVerhoeffCheckDigit("49123456789");
        String formatted = rawAadhaar.substring(0, 4) + " " + rawAadhaar.substring(4, 8) + " " + rawAadhaar.substring(8);
        String email = "aarav.mehta@example.in";
        String prompt = "Verify " + formatted + " and send receipt to " + email + " (cc " + email + ").";

        GatewayResult res = orchestrator.processPrompt(1L, "employee", "EMPLOYEE", prompt);
        assertEquals("MASK", res.verdict());
        assertTrue(res.providerInvoked());
        assertTrue(res.egressPassed());
        assertEquals(0, res.knownOriginalsLeaked());

        // Provider-bound payload must contain ZERO original sensitive values
        assertFalse(res.serializedOutboundPayload().contains(formatted));
        assertFalse(res.serializedOutboundPayload().contains(rawAadhaar));
        assertFalse(res.serializedOutboundPayload().contains(email));

        // Repeated identical email reuses the SAME token placeholder (2 distinct tokens total, 3 masked spans)
        assertEquals(2, res.tokenisedCount());
        assertEquals(3, res.outboundDecisions().size());
        assertEquals(res.outboundDecisions().get(1).placeholder(), res.outboundDecisions().get(2).placeholder());

        // Authorized restoration puts values back AFTER response inspection
        assertTrue(res.finalResponse().contains(formatted));
        assertTrue(res.finalResponse().contains(email));
        assertEquals(3, res.restoredCount());

        // Audit metadata & CSV export must NEVER contain raw prompt or PII
        AuditEventEntity saved = lastSavedAudit.get();
        when(auditRepo.search(any(), any(), any())).thenReturn(List.of(saved));
        String csv = auditService.exportMetadataCsv(null, null);
        assertFalse(saved.getDetectionCategoriesJson().contains(email));
        assertFalse(saved.getPolicyDecisionsJson().contains(formatted));
        assertFalse(csv.contains(email));
        assertFalse(csv.contains(formatted));
        assertFalse(csv.contains(rawAadhaar));
    }

    @Test
    void blockEntityPreventsProviderInvocationCompletely() {
        long before = provider.getInvocationCount();
        String secret = "aegis_key_unitTestBlockValue9876543210";
        GatewayResult res = orchestrator.processPrompt(1L, "employee", "EMPLOYEE", "Use key " + secret);

        assertEquals("BLOCK", res.verdict());
        assertFalse(res.providerInvoked());
        assertEquals(before, provider.getInvocationCount());
        assertEquals("BLOCKED_PRE_PROVIDER", res.egressStatus());
        assertFalse(res.finalResponse().contains(secret));
        assertFalse(lastSavedAudit.get().getPolicyDecisionsJson().contains(secret));
    }

    @Test
    void injectedSanitizationDefectIsCaughtByEgressGuardAndStopsProviderCall() {
        long before = provider.getInvocationCount();
        String rawAadhaar = "52345678901" + Checksums.computeVerhoeffCheckDigit("52345678901");
        GatewayResult res = orchestrator.processPrompt(
                1L, "employee", "EMPLOYEE",
                "Process ID " + rawAadhaar,
                new GatewayExecutionOptions(null, null, FixtureMode.NORMAL, true, true, false)
        );

        assertEquals("ERROR", res.verdict());
        assertFalse(res.egressPassed());
        assertFalse(res.providerInvoked());
        assertEquals(before, provider.getInvocationCount());
        assertEquals("EGRESS_BLOCKED_ORIGINAL_SURVIVED", res.egressStatus());
        assertEquals(1, res.knownOriginalsLeaked());
        assertFalse(res.serializedOutboundPayload().contains(rawAadhaar));
    }

    @Test
    void externalContextResponseLeaksAreMaskedOrBlockedIndependentlyOfPrompt() {
        GatewayResult maskedLeak = orchestrator.processPrompt(
                2L, "secadmin", "SECURITY_ADMIN",
                "Fetch summary for ticket #42",
                new GatewayExecutionOptions(null, null, FixtureMode.EXTERNAL_CONTEXT_AADHAAR_LEAK, true, false, false)
        );
        assertEquals("MASK", maskedLeak.verdict());
        assertEquals("RESPONSE_MASKED_LEAK_CAUGHT", maskedLeak.responseStatus());
        assertEquals(1, maskedLeak.responseLeaksCaught());
        assertFalse(maskedLeak.finalResponse().contains(ExternalContextFixture.SYNTHETIC_AADHAAR_LIKE));
        assertTrue(maskedLeak.finalResponse().contains("[REDACTED_AADHAAR_LIKE]"));

        GatewayResult blockedLeak = orchestrator.processPrompt(
                2L, "secadmin", "SECURITY_ADMIN",
                "Fetch tool credential status",
                new GatewayExecutionOptions(null, null, FixtureMode.EXTERNAL_CONTEXT_API_KEY_LEAK, true, false, false)
        );
        assertEquals("BLOCK", blockedLeak.verdict());
        assertEquals("RESPONSE_BLOCKED_BY_POLICY", blockedLeak.responseStatus());
        assertFalse(blockedLeak.finalResponse().contains(ExternalContextFixture.SYNTHETIC_API_KEY));
    }

    @Test
    void forgedAndExpiredPlaceholdersAreNeverRestored() {
        GatewayResult forged = orchestrator.processPrompt(
                2L, "secadmin", "SECURITY_ADMIN",
                "Summarize status",
                new GatewayExecutionOptions(null, null, FixtureMode.FORGED_PLACEHOLDER_IN_RESPONSE, true, false, false)
        );
        assertEquals("RESPONSE_UNRESOLVED_PLACEHOLDERS", forged.responseStatus());
        assertEquals(0, forged.restoredCount());
        assertEquals(1, forged.rejectedTokenCount());
        assertTrue(forged.finalResponse().contains(ExternalContextFixture.FORGED_PLACEHOLDER));

        String email = "ttl.canary@example.in";
        GatewayResult expired = orchestrator.processPrompt(
                2L, "secadmin", "SECURITY_ADMIN",
                "Send note to " + email,
                new GatewayExecutionOptions(null, null, FixtureMode.NORMAL, true, false, true)
        );
        assertEquals("RESPONSE_UNRESOLVED_PLACEHOLDERS", expired.responseStatus());
        assertEquals(0, expired.restoredCount());
        assertEquals(1, expired.rejectedTokenCount());
        assertFalse(expired.finalResponse().contains(email));
    }

    @Test
    void policyLoadFailureFailsClosedWithoutCallingProvider() {
        long before = provider.getInvocationCount();
        when(policyService.loadCurrentSnapshot()).thenThrow(new IllegalStateException("DB unreachable"));

        GatewayResult res = orchestrator.processPrompt(1L, "employee", "EMPLOYEE", "Hello world");
        assertEquals("ERROR", res.verdict());
        assertFalse(res.providerInvoked());
        assertEquals(before, provider.getInvocationCount());
        assertEquals("FAIL_CLOSED_ERROR", res.egressStatus());
    }
}
