package com.aegisai.gateway.policy;

import com.aegisai.gateway.common.EntityCategory;
import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;

public interface PolicyRuleRepository extends JpaRepository<PolicyRuleEntity, Long> {
    Optional<PolicyRuleEntity> findByCategory(EntityCategory category);
    List<PolicyRuleEntity> findAllByOrderByPriorityDescCategoryAsc();
    List<PolicyRuleEntity> findByEnabledTrue();
}
