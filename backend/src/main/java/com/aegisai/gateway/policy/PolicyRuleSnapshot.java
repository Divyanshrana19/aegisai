package com.aegisai.gateway.policy;

import com.aegisai.gateway.common.EntityCategory;
import com.aegisai.gateway.common.PolicyAction;
import com.aegisai.gateway.detection.RestrictedTermRule;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;

public final class PolicyRuleSnapshot {

    public record CategoryPolicy(
            EntityCategory category,
            PolicyAction action,
            int priority,
            boolean enabled,
            String description
    ) {}

    private final Map<EntityCategory, CategoryPolicy> categoryPolicies;
    private final List<RestrictedTermRule> restrictedTerms;
    private final PolicyAction forcedOverrideAction;

    public PolicyRuleSnapshot(
            Map<EntityCategory, CategoryPolicy> categoryPolicies,
            List<RestrictedTermRule> restrictedTerms
    ) {
        this(categoryPolicies, restrictedTerms, null);
    }

    public PolicyRuleSnapshot(
            Map<EntityCategory, CategoryPolicy> categoryPolicies,
            List<RestrictedTermRule> restrictedTerms,
            PolicyAction forcedOverrideAction
    ) {
        EnumMap<EntityCategory, CategoryPolicy> copy = new EnumMap<>(EntityCategory.class);
        copy.putAll(categoryPolicies);
        this.categoryPolicies = copy;
        this.restrictedTerms = List.copyOf(restrictedTerms);
        this.forcedOverrideAction = forcedOverrideAction;
    }

    public PolicyAction forcedOverrideAction() {
        return forcedOverrideAction;
    }

    public CategoryPolicy policyFor(EntityCategory category) {
        return categoryPolicies.get(category);
    }

    public Map<EntityCategory, CategoryPolicy> allCategoryPolicies() {
        return Map.copyOf(categoryPolicies);
    }

    public List<RestrictedTermRule> restrictedTerms() {
        return restrictedTerms;
    }

    /**
     * Returns a copy where every category policy and every restricted term uses the forced action
     * (used exclusively by isolated Canary Policy Replay under ALLOW, MASK, and BLOCK).
     */
    public PolicyRuleSnapshot withForcedAction(PolicyAction forcedAction) {
        EnumMap<EntityCategory, CategoryPolicy> overridden = new EnumMap<>(EntityCategory.class);
        for (Map.Entry<EntityCategory, CategoryPolicy> entry : categoryPolicies.entrySet()) {
            CategoryPolicy p = entry.getValue();
            overridden.put(entry.getKey(), new CategoryPolicy(
                    p.category(), forcedAction, p.priority(), true,
                    "Policy replay override: " + forcedAction.name()
            ));
        }
        List<RestrictedTermRule> overriddenTerms = restrictedTerms.stream()
                .map(t -> new RestrictedTermRule(
                        t.id(), t.term(), t.matchMode(), forcedAction, t.enabled(),
                        "Policy replay override: " + forcedAction.name()
                ))
                .toList();
        return new PolicyRuleSnapshot(overridden, overriddenTerms, forcedAction);
    }

    public static PolicyRuleSnapshot defaultAcademicBaseline(List<RestrictedTermRule> terms) {
        EnumMap<EntityCategory, CategoryPolicy> map = new EnumMap<>(EntityCategory.class);
        put(map, EntityCategory.AADHAAR_LIKE, PolicyAction.MASK, 90, true, "12-digit Aadhaar-like Verhoeff candidate");
        put(map, EntityCategory.PAN, PolicyAction.MASK, 90, true, "Indian PAN-like identifier");
        put(map, EntityCategory.PAYMENT_CARD, PolicyAction.MASK, 95, true, "Luhn-validated payment card pattern");
        put(map, EntityCategory.INDIAN_MOBILE, PolicyAction.MASK, 75, true, "Normalised Indian mobile number");
        put(map, EntityCategory.EMAIL, PolicyAction.MASK, 70, true, "Email-like address");
        put(map, EntityCategory.IFSC, PolicyAction.MASK, 70, true, "IFSC bank branch code");
        put(map, EntityCategory.UPI_ID, PolicyAction.MASK, 80, true, "UPI handle identifier");
        put(map, EntityCategory.API_CREDENTIAL, PolicyAction.BLOCK, 100, true, "Common API key/credential format");
        put(map, EntityCategory.JWT, PolicyAction.BLOCK, 100, true, "Three-segment JWT structure");
        put(map, EntityCategory.PRIVATE_KEY, PolicyAction.BLOCK, 100, true, "PEM private key block/header");
        put(map, EntityCategory.HIGH_ENTROPY_CANDIDATE, PolicyAction.MASK, 60, true, "Heuristic entropy candidate");
        put(map, EntityCategory.RESTRICTED_TERM, PolicyAction.BLOCK, 98, true, "Admin-configured restricted term");
        return new PolicyRuleSnapshot(map, terms == null ? List.of() : terms);
    }

    private static void put(
            Map<EntityCategory, CategoryPolicy> map,
            EntityCategory cat,
            PolicyAction action,
            int priority,
            boolean enabled,
            String desc
    ) {
        map.put(cat, new CategoryPolicy(cat, action, priority, enabled, desc));
    }
}
