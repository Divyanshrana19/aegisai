package com.aegisai.gateway.detection;

import com.aegisai.gateway.common.PolicyAction;
import com.aegisai.gateway.policy.TermMatchMode;

public record RestrictedTermRule(
        Long id,
        String term,
        TermMatchMode matchMode,
        PolicyAction action,
        boolean enabled,
        String description
) {}
