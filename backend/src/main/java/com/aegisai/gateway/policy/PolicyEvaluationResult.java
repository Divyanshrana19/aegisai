package com.aegisai.gateway.policy;

import com.aegisai.gateway.common.PolicyAction;
import java.util.List;

public record PolicyEvaluationResult(
        PolicyAction overallAction,
        List<PolicyDecision> decisions,
        int blockedCount,
        int maskedCount,
        int allowedCount
) {
    public PolicyEvaluationResult {
        decisions = List.copyOf(decisions);
    }
}
