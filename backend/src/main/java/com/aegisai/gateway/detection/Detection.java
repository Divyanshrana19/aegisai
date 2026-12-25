package com.aegisai.gateway.detection;

import com.aegisai.gateway.common.EntityCategory;
import com.aegisai.gateway.common.PolicyAction;

/**
 * Structured detector match anchored strictly to original source offsets [startOffset, endOffset).
 * matchedText is intentionally omitted from toString() to avoid accidental log leakage.
 */
public record Detection(
        EntityCategory category,
        int startOffset,
        int endOffset,
        String matchedText,
        String validatorStatus,
        double confidence,
        String normalizationEvidence,
        String sourceView,
        PolicyAction termActionOverride,
        String ruleDetail
) {
    public boolean overlaps(Detection other) {
        return this.startOffset < other.endOffset && other.startOffset < this.endOffset;
    }

    @Override
    public String toString() {
        return "Detection[category=" + category
                + ", start=" + startOffset
                + ", end=" + endOffset
                + ", len=" + (endOffset - startOffset)
                + ", status=" + validatorStatus
                + ", evidence=" + normalizationEvidence
                + ", view=" + sourceView + "]";
    }
}
