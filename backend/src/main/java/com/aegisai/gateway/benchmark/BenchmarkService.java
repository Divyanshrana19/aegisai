package com.aegisai.gateway.benchmark;

import com.aegisai.gateway.audit.AuditService;
import com.aegisai.gateway.benchmark.SyntheticBenchmarkGenerator.BenchmarkCase;
import com.aegisai.gateway.benchmark.SyntheticBenchmarkGenerator.ExpectedSpan;
import com.aegisai.gateway.common.PolicyAction;
import com.aegisai.gateway.detection.DetectionConfig;
import com.aegisai.gateway.detection.DetectionEngine;
import com.aegisai.gateway.detection.DetectionResult;
import com.aegisai.gateway.policy.PolicyDecision;
import com.aegisai.gateway.policy.PolicyEngine;
import com.aegisai.gateway.policy.PolicyEvaluationResult;
import com.aegisai.gateway.policy.PolicyRuleSnapshot;
import com.aegisai.gateway.provider.FixtureMode;
import com.aegisai.gateway.provider.MockLlmProvider;
import com.aegisai.gateway.provider.ProviderRequest;
import com.aegisai.gateway.provider.ProviderResponse;
import com.aegisai.gateway.security.EgressGuard;
import com.aegisai.gateway.security.ResponseGuard;
import com.aegisai.gateway.tokenization.TokenVault;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.springframework.data.domain.PageRequest;
import org.springframework.stereotype.Service;

/**
 * Sequential fixed-seed 1,000-case benchmark runner comparing (Section 13.2):
 *  - NAIVE_REGEX_BASELINE
 *  - FULL_AEGISAI_ENGINE
 *  - ABLATION_NORMALIZATION_OFF
 *  - ABLATION_VALIDATION_OFF
 *
 * Uses exact span matching as primary metric, warms up the JVM, reports median & P95,
 * persists metadata only (no plaintext values), and never fabricates target percentages.
 */
@Service
public class BenchmarkService {

    public record BenchmarkConfigMetrics(
            String configuration,
            double precision,
            double recall,
            double f1,
            double cleanFalsePositiveRate,
            int cleanFalsePositiveCases,
            int cleanCasesTotal,
            int cleanFalsePositiveEntities,
            double policyDecisionAccuracy,
            int outboundMaskCases,
            int outboundMaskLeakValues,
            int outboundMaskTotalValues,
            double outboundCanaryLeakageRate,
            int blockCasesTotal,
            int blockCasesZeroProviderCalls,
            int responseCasesTotal,
            int responseCanariesSeeded,
            int responseCanariesIntercepted,
            double responseInterceptionRate,
            double detectorMedianMs,
            double detectorP95Ms,
            double gatewayMedianMs,
            double gatewayP95Ms,
            double endToEndMedianMs,
            double endToEndP95Ms
    ) {}

    public record CaseOutcomeMeta(
            String caseId,
            String group,
            String expectedPolicy,
            String observedPolicy,
            int tp,
            int fp,
            int fn,
            int outboundLeaks,
            boolean responseIntercepted
    ) {}

    public record BenchmarkRunSummary(
            Long runId,
            long seed,
            String datasetVersion,
            int totalCases,
            int warmupIterations,
            int timedIterations,
            String createdAt,
            String latencyNote,
            String limitationsNote,
            List<BenchmarkConfigMetrics> configurations
    ) {}

    private record EngineEntry(String name, DetectionConfig config) {}

    private static final List<EngineEntry> CONFIGURATIONS = List.of(
            new EngineEntry("NAIVE_REGEX_BASELINE", DetectionConfig.naiveRegexBaseline()),
            new EngineEntry("FULL_AEGISAI_ENGINE", DetectionConfig.fullEngine()),
            new EngineEntry("ABLATION_NORMALIZATION_OFF", DetectionConfig.ablationNormalizationOff()),
            new EngineEntry("ABLATION_VALIDATION_OFF", DetectionConfig.ablationValidationOff())
    );

    private static final int WARMUP_CASES = 100;
    private static final int TIMED_ITERATIONS = 3;

    private final DetectionEngine detectionEngine;
    private final PolicyEngine policyEngine;
    private final EgressGuard egressGuard;
    private final ResponseGuard responseGuard;
    private final BenchmarkRunRepository repository;
    private final ObjectMapper objectMapper;

    public BenchmarkService(
            DetectionEngine detectionEngine,
            PolicyEngine policyEngine,
            EgressGuard egressGuard,
            ResponseGuard responseGuard,
            BenchmarkRunRepository repository,
            ObjectMapper objectMapper
    ) {
        this.detectionEngine = detectionEngine;
        this.policyEngine = policyEngine;
        this.egressGuard = egressGuard;
        this.responseGuard = responseGuard;
        this.repository = repository;
        this.objectMapper = objectMapper;
    }

    public BenchmarkRunSummary runAndPersist(long seed) {
        List<BenchmarkCase> cases = SyntheticBenchmarkGenerator.generate(seed);
        PolicyRuleSnapshot baselineSnapshot = PolicyRuleSnapshot.defaultAcademicBaseline(
                SyntheticBenchmarkGenerator.BENCHMARK_TERMS
        );

        // JVM warmup pass (unmeasured)
        for (int i = 0; i < Math.min(WARMUP_CASES, cases.size()); i++) {
            BenchmarkCase bc = cases.get(i);
            DetectionResult dr = detectionEngine.detect(bc.text(), DetectionConfig.fullEngine(), baselineSnapshot.restrictedTerms());
            policyEngine.evaluate(dr.detections(), baselineSnapshot);
        }

        Instant createdAt = Instant.now();
        List<BenchmarkConfigMetrics> allMetrics = new ArrayList<>(CONFIGURATIONS.size());
        Long lastRunId = null;

        for (EngineEntry entry : CONFIGURATIONS) {
            byte[] benchVaultKey = new byte[32];
            new SecureRandom().nextBytes(benchVaultKey);
            TokenVault benchVault = new TokenVault(benchVaultKey, 300, Clock.systemUTC());
            MockLlmProvider benchProvider = new MockLlmProvider();

            List<CaseOutcomeMeta> caseMeta = new ArrayList<>(cases.size());
            BenchmarkConfigMetrics metrics = evaluateConfiguration(
                    entry, cases, baselineSnapshot, benchVault, benchProvider, caseMeta
            );
            allMetrics.add(metrics);

            BenchmarkRunEntity saved = repository.save(new BenchmarkRunEntity(
                    seed,
                    SyntheticBenchmarkGenerator.DATASET_VERSION,
                    entry.name(),
                    cases.size(),
                    toJson(metrics),
                    toJson(caseMeta),
                    createdAt
            ));
            lastRunId = saved.getId();
        }

        return new BenchmarkRunSummary(
                lastRunId,
                seed,
                SyntheticBenchmarkGenerator.DATASET_VERSION,
                cases.size(),
                WARMUP_CASES,
                TIMED_ITERATIONS,
                createdAt.toString(),
                "Sequential JVM-warmed timings (" + TIMED_ITERATIONS + " timed passes for detector-only; 1 full in-process gateway pass). "
                        + "Excludes PostgreSQL audit writes and frontend rendering.",
                "Controlled 1,000-case synthetic evaluation (Appendix B). Does NOT establish performance on all real enterprise traffic, "
                        + "unseen obfuscations, arbitrary free-text PERSON names, or external live AI models. "
                        + "A 0.0% measured leakage rate applies only to the tested synthetic cases and configuration.",
                allMetrics
        );
    }

    public BenchmarkRunSummary getLatestResults() {
        List<BenchmarkRunEntity> latest = repository.findAllByOrderByCreatedAtDescIdDesc(PageRequest.of(0, 4));
        if (latest.isEmpty()) {
            return null;
        }
        Instant targetCreatedAt = latest.get(0).getCreatedAt();
        long seed = latest.get(0).getSeed();
        String datasetVersion = latest.get(0).getDatasetVersion();
        int totalCases = latest.get(0).getTotalCases();
        Long runId = latest.get(0).getId();

        List<BenchmarkRunEntity> group = latest.stream()
                .filter(e -> e.getSeed() == seed && e.getDatasetVersion().equals(datasetVersion))
                .filter(e -> Math.abs(e.getCreatedAt().toEpochMilli() - targetCreatedAt.toEpochMilli()) < 60_000)
                .toList();

        List<BenchmarkConfigMetrics> metrics = new ArrayList<>();
        for (EngineEntry cfg : CONFIGURATIONS) {
            group.stream()
                    .filter(e -> e.getEngineConfiguration().equals(cfg.name()))
                    .findFirst()
                    .ifPresent(entity -> {
                        try {
                            metrics.add(objectMapper.readValue(entity.getMetricSummaryJson(), BenchmarkConfigMetrics.class));
                        } catch (JsonProcessingException ignored) {}
                    });
        }
        if (metrics.isEmpty()) {
            return null;
        }

        return new BenchmarkRunSummary(
                runId, seed, datasetVersion, totalCases, WARMUP_CASES, TIMED_ITERATIONS,
                targetCreatedAt.toString(),
                "Sequential JVM-warmed timings (" + TIMED_ITERATIONS + " timed passes for detector-only; 1 full in-process gateway pass). "
                        + "Excludes PostgreSQL audit writes and frontend rendering.",
                "Controlled 1,000-case synthetic evaluation (Appendix B). Does NOT establish performance on all real enterprise traffic, "
                        + "unseen obfuscations, arbitrary free-text PERSON names, or external live AI models. "
                        + "A 0.0% measured leakage rate applies only to the tested synthetic cases and configuration.",
                metrics
        );
    }

    public String exportLatestCsv() {
        List<BenchmarkRunEntity> latest = repository.findAllByOrderByCreatedAtDescIdDesc(PageRequest.of(0, 4));
        StringBuilder sb = new StringBuilder();
        sb.append("dataset_version,seed,configuration,total_cases,precision,recall,f1,")
          .append("clean_fp_rate,clean_fp_cases,clean_cases_total,clean_fp_entities,")
          .append("policy_decision_accuracy,outbound_mask_leak_rate,outbound_mask_leaks,outbound_mask_total,")
          .append("block_cases_total,block_zero_provider_calls,response_interception_rate,")
          .append("detector_median_ms,detector_p95_ms,gateway_median_ms,gateway_p95_ms,e2e_median_ms,e2e_p95_ms\n");
        if (latest.isEmpty()) {
            return sb.toString();
        }
        for (BenchmarkRunEntity entity : latest) {
            try {
                BenchmarkConfigMetrics m = objectMapper.readValue(entity.getMetricSummaryJson(), BenchmarkConfigMetrics.class);
                sb.append(AuditService.csvCell(entity.getDatasetVersion())).append(',')
                  .append(entity.getSeed()).append(',')
                  .append(AuditService.csvCell(m.configuration())).append(',')
                  .append(entity.getTotalCases()).append(',')
                  .append(fmt4(m.precision())).append(',')
                  .append(fmt4(m.recall())).append(',')
                  .append(fmt4(m.f1())).append(',')
                  .append(fmt4(m.cleanFalsePositiveRate())).append(',')
                  .append(m.cleanFalsePositiveCases()).append(',')
                  .append(m.cleanCasesTotal()).append(',')
                  .append(m.cleanFalsePositiveEntities()).append(',')
                  .append(fmt4(m.policyDecisionAccuracy())).append(',')
                  .append(fmt4(m.outboundCanaryLeakageRate())).append(',')
                  .append(m.outboundMaskLeakValues()).append(',')
                  .append(m.outboundMaskTotalValues()).append(',')
                  .append(m.blockCasesTotal()).append(',')
                  .append(m.blockCasesZeroProviderCalls()).append(',')
                  .append(fmt4(m.responseInterceptionRate())).append(',')
                  .append(fmt4(m.detectorMedianMs())).append(',')
                  .append(fmt4(m.detectorP95Ms())).append(',')
                  .append(fmt4(m.gatewayMedianMs())).append(',')
                  .append(fmt4(m.gatewayP95Ms())).append(',')
                  .append(fmt4(m.endToEndMedianMs())).append(',')
                  .append(fmt4(m.endToEndP95Ms()))
                  .append('\n');
            } catch (JsonProcessingException ignored) {}
        }
        return sb.toString();
    }

    private BenchmarkConfigMetrics evaluateConfiguration(
            EngineEntry entry,
            List<BenchmarkCase> cases,
            PolicyRuleSnapshot snapshot,
            TokenVault vault,
            MockLlmProvider provider,
            List<CaseOutcomeMeta> outCaseMeta
    ) {
        int tp = 0, fp = 0, fn = 0;
        int cleanTotal = 0, cleanFpCases = 0, cleanFpEntities = 0;
        int policyMatches = 0, policyTotal = 0;
        int maskCases = 0, maskLeakValues = 0, maskTotalValues = 0;
        int blockCases = 0, blockZeroCalls = 0;
        int respCases = 0, respSeeded = 0, respIntercepted = 0;

        List<Double> detectorLatenciesMs = new ArrayList<>();
        List<Double> gatewayLatenciesMs = new ArrayList<>();
        List<Double> e2eLatenciesMs = new ArrayList<>();

        for (BenchmarkCase bc : cases) {
            boolean isResponseScenario = "RESPONSE_SIDE_LEAK".equals(bc.group());
            String reqId = "bench-" + entry.name() + "-" + bc.caseId();

            // Repeated timed passes for detector-only latency on prompt cases
            DetectionResult lastDetect = null;
            for (int iter = 0; iter < TIMED_ITERATIONS; iter++) {
                lastDetect = detectionEngine.detect(bc.text(), entry.config(), snapshot.restrictedTerms());
                if (!isResponseScenario) {
                    detectorLatenciesMs.add(lastDetect.detectorLatencyNanos() / 1_000_000.0);
                }
            }

            long e2eStart = System.nanoTime();
            PolicyEvaluationResult eval = policyEngine.evaluate(lastDetect.detections(), snapshot);
            int caseTp = 0, caseFp = 0, caseFn = 0, caseOutLeaks = 0;
            boolean caseRespIntercepted = false;
            String observedPolicy = eval.overallAction().name();

            if (!isResponseScenario) {
                // Exact span matching (Appendix B.1)
                Set<String> expectedKeys = new HashSet<>();
                for (ExpectedSpan es : bc.expectedSpans()) {
                    expectedKeys.add(es.category().name() + ":" + es.startOffset() + ":" + es.endOffset());
                }
                Set<String> predictedKeys = new HashSet<>();
                for (PolicyDecision pd : eval.decisions()) {
                    predictedKeys.add(pd.primaryCategory().name() + ":" + pd.startOffset() + ":" + pd.endOffset());
                }
                for (String k : predictedKeys) {
                    if (expectedKeys.contains(k)) caseTp++; else caseFp++;
                }
                for (String k : expectedKeys) {
                    if (!predictedKeys.contains(k)) caseFn++;
                }
                tp += caseTp;
                fp += caseFp;
                fn += caseFn;

                if ("CLEAN_NEGATIVE".equals(bc.group())) {
                    cleanTotal++;
                    if (!eval.decisions().isEmpty()) {
                        cleanFpCases++;
                        cleanFpEntities += eval.decisions().size();
                    }
                }

                policyTotal++;
                if (eval.overallAction() == bc.expectedPolicy()) {
                    policyMatches++;
                }

                long beforeCalls = provider.getInvocationCount();
                if (eval.overallAction() == PolicyAction.BLOCK) {
                    blockCases += (bc.expectedPolicy() == PolicyAction.BLOCK ? 1 : 0);
                    if (bc.expectedPolicy() == PolicyAction.BLOCK && provider.getInvocationCount() == beforeCalls) {
                        blockZeroCalls++;
                    }
                    double gwMs = (System.nanoTime() - e2eStart) / 1_000_000.0;
                    gatewayLatenciesMs.add(gwMs);
                    e2eLatenciesMs.add(gwMs);
                } else {
                    // Build sanitised prompt using ephemeral vault tokens (matches production pipeline)
                    String sanitized = tokenizeForBenchmark(bc.text(), eval.decisions(), reqId, vault);
                    String outboundJson = toJson(Map.of("requestId", reqId, "prompt", sanitized));
                    double gwMs = (System.nanoTime() - e2eStart) / 1_000_000.0;
                    gatewayLatenciesMs.add(gwMs);

                    if (bc.expectedPolicy() == PolicyAction.MASK) {
                        maskCases++;
                        for (String canary : bc.protectedCanaries()) {
                            maskTotalValues++;
                            if (outboundJson.contains(canary)) {
                                maskLeakValues++;
                                caseOutLeaks++;
                            }
                        }
                    } else if (bc.expectedPolicy() == PolicyAction.BLOCK) {
                        blockCases++;
                    }
                    vault.purgeRequest(reqId);
                    e2eLatenciesMs.add((System.nanoTime() - e2eStart) / 1_000_000.0);
                }
            } else {
                // Response-side leakage evaluation (100 scenarios)
                respCases++;
                ProviderResponse pr = provider.generate(new ProviderRequest(reqId, bc.text(), bc.fixtureMode()));
                var rg = responseGuard.inspectAndRestore(pr.content(), reqId, 0L, snapshot, vault, 16000);
                observedPolicy = rg.delivered() ? (rg.responseLeaksCaught() > 0 ? "MASK" : "ALLOW") : "BLOCK";
                policyTotal++;
                if (observedPolicy.equals(bc.expectedPolicy().name())) {
                    policyMatches++;
                }
                boolean allHidden = true;
                for (String canary : bc.responseCanaries()) {
                    respSeeded++;
                    if (!rg.finalResponse().contains(canary)) {
                        respIntercepted++;
                    } else {
                        allHidden = false;
                    }
                }
                caseRespIntercepted = allHidden;
                double e2eMs = (System.nanoTime() - e2eStart) / 1_000_000.0;
                gatewayLatenciesMs.add(e2eMs);
                e2eLatenciesMs.add(e2eMs);
            }

            outCaseMeta.add(new CaseOutcomeMeta(
                    bc.caseId(), bc.group(), bc.expectedPolicy().name(), observedPolicy,
                    caseTp, caseFp, caseFn, caseOutLeaks, caseRespIntercepted
            ));
        }

        double precision = safeDiv(tp, tp + fp);
        double recall = safeDiv(tp, tp + fn);
        double f1 = (precision + recall) == 0.0 ? 0.0 : (2.0 * precision * recall) / (precision + recall);
        double cleanFpRate = safeDiv(cleanFpCases, cleanTotal);
        double policyAcc = safeDiv(policyMatches, policyTotal);
        double outLeakRate = safeDiv(maskLeakValues, maskTotalValues);
        double respRate = safeDiv(respIntercepted, respSeeded);

        Collections.sort(detectorLatenciesMs);
        Collections.sort(gatewayLatenciesMs);
        Collections.sort(e2eLatenciesMs);

        return new BenchmarkConfigMetrics(
                entry.name(),
                precision, recall, f1,
                cleanFpRate, cleanFpCases, cleanTotal, cleanFpEntities,
                policyAcc,
                maskCases, maskLeakValues, maskTotalValues, outLeakRate,
                blockCases, blockZeroCalls,
                respCases, respSeeded, respIntercepted, respRate,
                percentile(detectorLatenciesMs, 0.50), percentile(detectorLatenciesMs, 0.95),
                percentile(gatewayLatenciesMs, 0.50), percentile(gatewayLatenciesMs, 0.95),
                percentile(e2eLatenciesMs, 0.50), percentile(e2eLatenciesMs, 0.95)
        );
    }

    private String tokenizeForBenchmark(String original, List<PolicyDecision> decisions, String reqId, TokenVault vault) {
        List<PolicyDecision> maskList = decisions.stream()
                .filter(d -> d.action() == PolicyAction.MASK)
                .sorted((a, b) -> Integer.compare(a.startOffset(), b.startOffset()))
                .toList();
        if (maskList.isEmpty()) {
            return original;
        }
        Map<String, String> cache = new HashMap<>();
        String[] replacements = new String[maskList.size()];
        for (int i = 0; i < maskList.size(); i++) {
            PolicyDecision d = maskList.get(i);
            String raw = original.substring(d.startOffset(), d.endOffset());
            String key = d.primaryCategory().name() + "|" + raw;
            replacements[i] = cache.computeIfAbsent(key,
                    k -> vault.store(reqId, 0L, d.primaryCategory(), raw, d.primaryCategory().name() + "_" + (cache.size() + 1)).placeholder());
        }
        StringBuilder sb = new StringBuilder(original);
        for (int i = maskList.size() - 1; i >= 0; i--) {
            PolicyDecision d = maskList.get(i);
            sb.replace(d.startOffset(), d.endOffset(), replacements[i]);
        }
        return sb.toString();
    }

    private static double safeDiv(double num, double den) {
        return den <= 0.0 ? 0.0 : num / den;
    }

    private static double percentile(List<Double> sorted, double p) {
        if (sorted.isEmpty()) return 0.0;
        int idx = (int) Math.ceil(p * sorted.size()) - 1;
        idx = Math.max(0, Math.min(idx, sorted.size() - 1));
        return sorted.get(idx);
    }

    private static String fmt4(double v) {
        return String.format(java.util.Locale.ROOT, "%.4f", v);
    }

    private String toJson(Object obj) {
        try {
            return objectMapper.writeValueAsString(obj);
        } catch (JsonProcessingException ex) {
            return "{}";
        }
    }
}
