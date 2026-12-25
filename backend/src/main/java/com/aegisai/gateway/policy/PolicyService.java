package com.aegisai.gateway.policy;

import com.aegisai.gateway.common.EntityCategory;
import com.aegisai.gateway.detection.RestrictedTermRule;
import com.aegisai.gateway.policy.PolicyRuleSnapshot.CategoryPolicy;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import org.springframework.stereotype.Service;

/**
 * Loads live policies and restricted terms from PostgreSQL.
 * Fails closed by propagating repository exceptions rather than bypassing controls.
 */
@Service
public class PolicyService {

    private final PolicyRuleRepository policyRuleRepository;
    private final RestrictedTermRepository restrictedTermRepository;

    public PolicyService(
            PolicyRuleRepository policyRuleRepository,
            RestrictedTermRepository restrictedTermRepository
    ) {
        this.policyRuleRepository = policyRuleRepository;
        this.restrictedTermRepository = restrictedTermRepository;
    }

    public PolicyRuleSnapshot loadCurrentSnapshot() {
        List<PolicyRuleEntity> rules = policyRuleRepository.findAllByOrderByPriorityDescCategoryAsc();
        Map<EntityCategory, CategoryPolicy> map = new EnumMap<>(EntityCategory.class);
        for (PolicyRuleEntity entity : rules) {
            map.put(entity.getCategory(), new CategoryPolicy(
                    entity.getCategory(),
                    entity.getAction(),
                    entity.getPriority(),
                    entity.isEnabled(),
                    entity.getDescription()
            ));
        }

        List<RestrictedTermRule> terms = restrictedTermRepository.findByEnabledTrueOrderByIdAsc().stream()
                .map(t -> new RestrictedTermRule(
                        t.getId(),
                        t.getTerm(),
                        t.getMatchMode(),
                        t.getAction(),
                        t.isEnabled(),
                        t.getDescription()
                ))
                .toList();

        return new PolicyRuleSnapshot(map, terms);
    }
}
