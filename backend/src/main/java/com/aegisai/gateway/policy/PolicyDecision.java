package com.aegisai.gateway.policy;

import com.aegisai.gateway.common.EntityCategory;
import com.aegisai.gateway.common.PolicyAction;
import java.util.List;

/**
 * Resolved non-overlapping decision for an original source span [startOffset, endOffset).
 * Never includes the matched plaintext value in toString().
 */
public record PolicyDecision(
        EntityCategory primaryCategory,
        int startOffset,
        int endOffset,
        PolicyAction action,
        int rulePriority,
        String validatorStatus,
        String normalizationEvidence,
        String reason,
        List<EvidenceItem> evidence
) {
    public record EvidenceItem(
            EntityCategory category,
            int startOffset,
            int endOffset,
            PolicyAction candidateAction,
            String validatorStatus,
            String normalizationEvidence,
            String sourceView
    ) {}

    public PolicyDecision {
        evidence = List.copyOf(evidence);
    }

    @Override
    public String toString() {
        return "PolicyDecision[category=" + primaryCategory
                + ", start=" + startOffset
                + ", end=" + endOffset
                + ", action=" + action
                + ", reason=" + reason + "]";
    }
}
