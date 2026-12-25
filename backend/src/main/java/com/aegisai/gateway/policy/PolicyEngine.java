package com.aegisai.gateway.policy;

import com.aegisai.gateway.common.EntityCategory;
import com.aegisai.gateway.common.PolicyAction;
import com.aegisai.gateway.detection.Detection;
import com.aegisai.gateway.policy.PolicyDecision.EvidenceItem;
import com.aegisai.gateway.policy.PolicyRuleSnapshot.CategoryPolicy;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import org.springframework.stereotype.Component;

/**
 * Deterministic overlap resolution and policy precedence engine.
 * Rule (Sections 8.4 & 9.2):
 *  - BLOCK dominates MASK, and MASK dominates ALLOW on any overlapping region.
 *  - Adjacent spans (a.end == b.start) do NOT overlap and remain distinct.
 *  - Never applies multiple replacements to the same original characters.
 *  - Prefers more specific validated detector label while preserving all evidence.
 */
@Component
public class PolicyEngine {

    private static final Map<EntityCategory, Integer> SPECIFICITY = new EnumMap<>(EntityCategory.class);

    static {
        SPECIFICITY.put(EntityCategory.PRIVATE_KEY, 100);
        SPECIFICITY.put(EntityCategory.JWT, 95);
        SPECIFICITY.put(EntityCategory.API_CREDENTIAL, 90);
        SPECIFICITY.put(EntityCategory.PAYMENT_CARD, 85);
        SPECIFICITY.put(EntityCategory.AADHAAR_LIKE, 82);
        SPECIFICITY.put(EntityCategory.PAN, 80);
        SPECIFICITY.put(EntityCategory.IFSC, 75);
        SPECIFICITY.put(EntityCategory.EMAIL, 74);
        SPECIFICITY.put(EntityCategory.UPI_ID, 72);
        SPECIFICITY.put(EntityCategory.INDIAN_MOBILE, 70);
        SPECIFICITY.put(EntityCategory.RESTRICTED_TERM, 65);
        SPECIFICITY.put(EntityCategory.HIGH_ENTROPY_CANDIDATE, 30);
    }

    private record EvaluatedDetection(
            Detection detection,
            PolicyAction action,
            int priority,
            String reason
    ) {}

    public PolicyEvaluationResult evaluate(List<Detection> detections, PolicyRuleSnapshot snapshot) {
        if (detections == null || detections.isEmpty()) {
            return new PolicyEvaluationResult(PolicyAction.ALLOW, List.of(), 0, 0, 0);
        }

        List<EvaluatedDetection> evaluated = new ArrayList<>(detections.size());
        for (Detection d : detections) {
            evaluated.add(evaluateSingle(d, snapshot));
        }

        // Deterministic sort before interval clustering
        evaluated.sort(Comparator
                .comparingInt((EvaluatedDetection e) -> e.detection().startOffset())
                .thenComparingInt(e -> -e.detection().endOffset())
                .thenComparingInt(e -> -e.action().severity())
                .thenComparingInt(e -> -specificityOf(e.detection().category()))
                .thenComparing(e -> e.detection().category().name()));

        // Group overlapping intervals (strict overlap: next.start < clusterEnd)
        List<PolicyDecision> resolved = new ArrayList<>();
        List<EvaluatedDetection> cluster = new ArrayList<>();
        int clusterStart = -1;
        int clusterEnd = -1;

        for (EvaluatedDetection item : evaluated) {
            int s = item.detection().startOffset();
            int e = item.detection().endOffset();
            if (cluster.isEmpty()) {
                cluster.add(item);
                clusterStart = s;
                clusterEnd = e;
            } else if (s < clusterEnd) {
                cluster.add(item);
                clusterEnd = Math.max(clusterEnd, e);
            } else {
                resolved.add(resolveCluster(cluster, clusterStart, clusterEnd));
                cluster = new ArrayList<>();
                cluster.add(item);
                clusterStart = s;
                clusterEnd = e;
            }
        }
        if (!cluster.isEmpty()) {
            resolved.add(resolveCluster(cluster, clusterStart, clusterEnd));
        }

        PolicyAction overall = PolicyAction.ALLOW;
        int blocked = 0;
        int masked = 0;
        int allowed = 0;
        for (PolicyDecision pd : resolved) {
            overall = PolicyAction.higherSeverity(overall, pd.action());
            switch (pd.action()) {
                case BLOCK -> blocked++;
                case MASK -> masked++;
                case ALLOW -> allowed++;
            }
        }

        return new PolicyEvaluationResult(overall, resolved, blocked, masked, allowed);
    }

    private EvaluatedDetection evaluateSingle(Detection d, PolicyRuleSnapshot snapshot) {
        if (snapshot.forcedOverrideAction() != null) {
            return new EvaluatedDetection(
                    d,
                    snapshot.forcedOverrideAction(),
                    100,
                    "POLICY_REPLAY_OVERRIDE_" + snapshot.forcedOverrideAction().name()
            );
        }
        CategoryPolicy rule = snapshot.policyFor(d.category());
        if (rule == null) {
            // Fail-safe default for unknown/missing category rule: MASK unless explicitly configured
            return new EvaluatedDetection(d, PolicyAction.MASK, 50, "DEFAULT_FALLBACK_NO_RULE");
        }
        if (!rule.enabled()) {
            return new EvaluatedDetection(d, PolicyAction.ALLOW, rule.priority(),
                    "RULE_DISABLED_" + d.category().name());
        }
        if (d.category() == EntityCategory.RESTRICTED_TERM && d.termActionOverride() != null) {
            return new EvaluatedDetection(d, d.termActionOverride(), rule.priority(),
                    "RESTRICTED_TERM_POLICY_" + d.termActionOverride().name());
        }
        return new EvaluatedDetection(d, rule.action(), rule.priority(),
                "CATEGORY_POLICY_" + d.category().name() + "_" + rule.action().name());
    }

    private PolicyDecision resolveCluster(List<EvaluatedDetection> cluster, int start, int end) {
        PolicyAction winningAction = PolicyAction.ALLOW;
        for (EvaluatedDetection e : cluster) {
            winningAction = PolicyAction.higherSeverity(winningAction, e.action());
        }

        final PolicyAction target = winningAction;
        EvaluatedDetection winner = cluster.stream()
                .filter(e -> e.action() == target)
                .max(Comparator
                        .comparingInt((EvaluatedDetection e) -> specificityOf(e.detection().category()))
                        .thenComparingInt(e -> e.priority())
                        .thenComparingInt(e -> e.detection().endOffset() - e.detection().startOffset())
                        .thenComparing((EvaluatedDetection e) -> e.detection().category().name(), Comparator.reverseOrder()))
                .orElseThrow();

        String reason = cluster.size() == 1
                ? winner.reason()
                : "OVERLAP_PRECEDENCE_" + winningAction.name() + "_FROM_" + winner.detection().category().name()
                  + "_(" + cluster.size() + "_MATCHES)";

        List<EvidenceItem> evidence = cluster.stream()
                .map(e -> new EvidenceItem(
                        e.detection().category(),
                        e.detection().startOffset(),
                        e.detection().endOffset(),
                        e.action(),
                        e.detection().validatorStatus(),
                        e.detection().normalizationEvidence(),
                        e.detection().sourceView()
                ))
                .toList();

        return new PolicyDecision(
                winner.detection().category(),
                start,
                end,
                winningAction,
                winner.priority(),
                winner.detection().validatorStatus(),
                mergeEvidenceTags(cluster),
                reason,
                evidence
        );
    }

    private String mergeEvidenceTags(List<EvaluatedDetection> cluster) {
        List<String> tags = new ArrayList<>();
        for (EvaluatedDetection e : cluster) {
            String ev = e.detection().normalizationEvidence();
            if (ev != null && !ev.isEmpty() && !"NONE".equals(ev)) {
                for (String part : ev.split(",")) {
                    if (!tags.contains(part)) {
                        tags.add(part);
                    }
                }
            }
        }
        return tags.isEmpty() ? "NONE" : String.join(",", tags);
    }

    private int specificityOf(EntityCategory category) {
        return SPECIFICITY.getOrDefault(category, 10);
    }
}
