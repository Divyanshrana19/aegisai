package com.aegisai.gateway.common;

public enum PolicyAction {
    ALLOW(0),
    MASK(1),
    BLOCK(2);

    private final int severity;

    PolicyAction(int severity) {
        this.severity = severity;
    }

    public int severity() {
        return severity;
    }

    public static PolicyAction higherSeverity(PolicyAction a, PolicyAction b) {
        return a.severity >= b.severity ? a : b;
    }
}
