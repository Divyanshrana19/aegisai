package com.aegisai.gateway.benchmark;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.aegisai.gateway.benchmark.BenchmarkService.BenchmarkConfigMetrics;
import com.aegisai.gateway.benchmark.BenchmarkService.BenchmarkRunSummary;
import com.aegisai.gateway.benchmark.SyntheticBenchmarkGenerator.BenchmarkCase;
import com.aegisai.gateway.detection.DetectionEngine;
import com.aegisai.gateway.policy.PolicyEngine;
import com.aegisai.gateway.security.EgressGuard;
import com.aegisai.gateway.security.ResponseGuard;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.data.domain.Pageable;

class BenchmarkTest {

    @Test
    void generatorProducesExact1000DeterministicCasesWithExpectedGroupCounts() {
        List<BenchmarkCase> run1 = SyntheticBenchmarkGenerator.generate(SyntheticBenchmarkGenerator.DEFAULT_SEED);
        List<BenchmarkCase> run2 = SyntheticBenchmarkGenerator.generate(SyntheticBenchmarkGenerator.DEFAULT_SEED);

        assertEquals(1000, run1.size());
        assertEquals(run1.get(150).text(), run2.get(150).text());
        assertEquals(run1.get(650).text(), run2.get(650).text());

        assertEquals(200, run1.stream().filter(c -> "CLEAN_NEGATIVE".equals(c.group())).count());
        assertEquals(250, run1.stream().filter(c -> "STRUCTURED_INDIAN_ID".equals(c.group())).count());
        assertEquals(150, run1.stream().filter(c -> "CREDENTIALS_AND_SECRETS".equals(c.group())).count());
        assertEquals(150, run1.stream().filter(c -> "OBFUSCATED".equals(c.group())).count());
        assertEquals(150, run1.stream().filter(c -> "RESTRICTED_TERMS".equals(c.group())).count());
        assertEquals(100, run1.stream().filter(c -> "RESPONSE_SIDE_LEAK".equals(c.group())).count());
    }

    @Test
    void fullBenchmarkExecutesAllFourConfigsAndExportsMetadataOnlyCsv() {
        ObjectMapper mapper = new ObjectMapper();
        DetectionEngine detectionEngine = new DetectionEngine();
        PolicyEngine policyEngine = new PolicyEngine();
        BenchmarkRunRepository repo = mock(BenchmarkRunRepository.class);
        List<BenchmarkRunEntity> saved = new ArrayList<>();
        when(repo.save(any(BenchmarkRunEntity.class))).thenAnswer(inv -> {
            BenchmarkRunEntity e = inv.getArgument(0);
            saved.add(e);
            return e;
        });
        when(repo.findAllByOrderByCreatedAtDescIdDesc(any(Pageable.class))).thenAnswer(inv -> saved);

        BenchmarkService service = new BenchmarkService(
                detectionEngine, policyEngine,
                new EgressGuard(detectionEngine, policyEngine, mapper),
                new ResponseGuard(detectionEngine, policyEngine),
                repo, mapper
        );

        BenchmarkRunSummary summary = service.runAndPersist(SyntheticBenchmarkGenerator.DEFAULT_SEED);
        assertEquals(1000, summary.totalCases());
        assertEquals(4, summary.configurations().size());
        assertEquals(4, saved.size());

        System.out.println("=== MEASURED 1,000-CASE SYNTHETIC BENCHMARK RESULTS (SEED " + summary.seed() + ") ===");
        for (BenchmarkConfigMetrics m : summary.configurations()) {
            System.out.printf(
                    "%-28s P=%.4f R=%.4f F1=%.4f CleanFP=%.4f (%d/%d, ent=%d) PolAcc=%.4f OutLeak=%.4f (%d/%d) BlkZero=%d/%d RespInt=%.4f (%d/%d) Det=%.2f/%.2fms GW=%.2f/%.2fms E2E=%.2f/%.2fms%n",
                    m.configuration(), m.precision(), m.recall(), m.f1(),
                    m.cleanFalsePositiveRate(), m.cleanFalsePositiveCases(), m.cleanCasesTotal(), m.cleanFalsePositiveEntities(),
                    m.policyDecisionAccuracy(),
                    m.outboundCanaryLeakageRate(), m.outboundMaskLeakValues(), m.outboundMaskTotalValues(),
                    m.blockCasesZeroProviderCalls(), m.blockCasesTotal(),
                    m.responseInterceptionRate(), m.responseCanariesIntercepted(), m.responseCanariesSeeded(),
                    m.detectorMedianMs(), m.detectorP95Ms(),
                    m.gatewayMedianMs(), m.gatewayP95Ms(),
                    m.endToEndMedianMs(), m.endToEndP95Ms()
            );
        }

        BenchmarkConfigMetrics naive = summary.configurations().get(0);
        BenchmarkConfigMetrics full = summary.configurations().get(1);
        BenchmarkConfigMetrics noNorm = summary.configurations().get(2);
        BenchmarkConfigMetrics noVal = summary.configurations().get(3);

        // Meaningful sanity assertions on real measured deltas (not hardcoded target scores)
        assertTrue(full.f1() > naive.f1(), "Full engine F1 should beat naive regex baseline");
        assertTrue(full.recall() > noNorm.recall(), "Full engine recall should beat normalisation-off ablation");
        assertTrue(full.cleanFalsePositiveRate() < noVal.cleanFalsePositiveRate(),
                "Full engine should have lower clean-set FP rate than validation-off ablation");
        assertEquals(1.0, full.responseInterceptionRate(), 0.0001);

        // Verify metadata-only CSV contains zero plaintext secrets
        String csv = service.exportLatestCsv();
        assertTrue(csv.contains("FULL_AEGISAI_ENGINE"));
        assertFalse(csv.contains("aegis_key_"));
        assertFalse(csv.contains("AKIA"));
        assertFalse(csv.contains("BEGIN RSA PRIVATE KEY"));
    }
}
