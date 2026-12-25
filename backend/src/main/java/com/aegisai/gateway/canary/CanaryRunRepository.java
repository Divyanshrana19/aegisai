package com.aegisai.gateway.canary;

import java.util.List;
import java.util.Optional;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;

public interface CanaryRunRepository extends JpaRepository<CanaryRunEntity, Long> {
    List<CanaryRunEntity> findAllByOrderByStartedAtDesc(Pageable pageable);
    Optional<CanaryRunEntity> findFirstByScenarioIdOrderByStartedAtDesc(String scenarioId);
}
