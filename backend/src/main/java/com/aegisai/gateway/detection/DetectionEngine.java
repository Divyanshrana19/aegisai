package com.aegisai.gateway.detection;

import com.aegisai.gateway.normalization.NormalizationConfig;
import com.aegisai.gateway.normalization.NormalizedText;
import com.aegisai.gateway.normalization.NormalizedText.Base64Candidate;
import com.aegisai.gateway.normalization.TextNormalizer;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.springframework.stereotype.Component;

/**
 * Orchestrates bounded normalisation and deterministic Java detectors.
 * Measures detector-only latency (normalisation + detection) in nanoseconds.
 */
@Component
public class DetectionEngine {

    private final TextNormalizer normalizer = new TextNormalizer();

    public DetectionResult detect(String input, DetectionConfig config, List<RestrictedTermRule> restrictedTerms) {
        long startNanos = System.nanoTime();
        String safeInput = input == null ? "" : input;
        if (safeInput.isEmpty()) {
            return new DetectionResult(List.of(), System.nanoTime() - startNanos, 0);
        }

        NormalizationConfig normConfig = config.enableNormalization()
                ? NormalizationConfig.full()
                : NormalizationConfig.disabled();

        NormalizedText normalized = normalizer.normalize(safeInput, normConfig);
        List<Detection> raw = new ArrayList<>();

        // 1. Primary view: structured recognisers + entropy heuristic + restricted terms
        PatternDetectors.detectAllStructured(
                safeInput, normalized.getPrimaryView(), config, "PRIMARY", null, null, null, raw
        );
        if (config.enableRestrictedTerms()) {
            PatternDetectors.detectRestrictedTerms(
                    safeInput, normalized.getPrimaryView(), restrictedTerms, "PRIMARY", null, null, null, raw
            );
        }

        // 2. Leetspeak view (ONLY restricted terms, preserving exact original spans)
        if (config.enableNormalization() && config.enableRestrictedTerms()) {
            PatternDetectors.detectRestrictedTerms(
                    safeInput, normalized.getLeetspeakView(), restrictedTerms, "LEETSPEAK", null, null, null, raw
            );
        }

        // 3. Base64 decoded candidates (non-recursive, capped at 4 KB; whole-token span rule per Appendix C.2)
        int b64Count = normalized.getBase64Candidates().size();
        if (config.enableNormalization() && b64Count > 0) {
            for (Base64Candidate candidate : normalized.getBase64Candidates()) {
                NormalizationConfig innerNormCfg = new NormalizationConfig(
                        true, true, true, true, false,
                        NormalizationConfig.DEFAULT_BASE64_MIN_CHARS,
                        NormalizationConfig.DEFAULT_BASE64_MAX_DECODED_BYTES
                );
                NormalizedText innerNorm = normalizer.normalize(candidate.decodedText(), innerNormCfg);
                PatternDetectors.detectAllStructured(
                        safeInput,
                        innerNorm.getPrimaryView(),
                        config,
                        "BASE64_DECODED",
                        candidate.originalStart(),
                        candidate.originalEnd(),
                        "BASE64_WHOLE_TOKEN",
                        raw
                );
                if (config.enableRestrictedTerms()) {
                    PatternDetectors.detectRestrictedTerms(
                            safeInput,
                            innerNorm.getPrimaryView(),
                            restrictedTerms,
                            "BASE64_DECODED",
                            candidate.originalStart(),
                            candidate.originalEnd(),
                            "BASE64_WHOLE_TOKEN",
                            raw
                    );
                    PatternDetectors.detectRestrictedTerms(
                            safeInput,
                            innerNorm.getLeetspeakView(),
                            restrictedTerms,
                            "BASE64_DECODED_LEETSPEAK",
                            candidate.originalStart(),
                            candidate.originalEnd(),
                            "BASE64_WHOLE_TOKEN,LEETSPEAK",
                            raw
                    );
                }
            }
        }

        List<Detection> deduped = deduplicateExact(raw);
        long elapsedNanos = System.nanoTime() - startNanos;
        return new DetectionResult(deduped, elapsedNanos, b64Count);
    }

    private List<Detection> deduplicateExact(List<Detection> raw) {
        Map<String, Detection> bestByKey = new LinkedHashMap<>();
        for (Detection d : raw) {
            String key = d.category().name() + ":" + d.startOffset() + ":" + d.endOffset() + ":"
                    + (d.termActionOverride() == null ? "" : d.termActionOverride().name());
            Detection existing = bestByKey.get(key);
            if (existing == null || preferCandidate(d, existing)) {
                bestByKey.put(key, d);
            }
        }
        List<Detection> list = new ArrayList<>(bestByKey.values());
        list.sort(Comparator.comparingInt(Detection::startOffset)
                .thenComparingInt(d -> -d.endOffset())
                .thenComparing(d -> d.category().name()));
        return list;
    }

    private boolean preferCandidate(Detection candidate, Detection existing) {
        // Prefer PRIMARY over LEETSPEAK if both matched exact same span, and higher confidence otherwise
        if (candidate.confidence() != existing.confidence()) {
            return candidate.confidence() > existing.confidence();
        }
        if ("PRIMARY".equals(candidate.sourceView()) && !"PRIMARY".equals(existing.sourceView())) {
            return true;
        }
        return false;
    }
}
