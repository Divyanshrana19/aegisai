package com.aegisai.gateway.policy;

import java.util.List;
import org.springframework.data.jpa.repository.JpaRepository;

public interface RestrictedTermRepository extends JpaRepository<RestrictedTermEntity, Long> {
    List<RestrictedTermEntity> findAllByOrderByIdAsc();
    List<RestrictedTermEntity> findByEnabledTrueOrderByIdAsc();
    boolean existsByTermIgnoreCaseAndMatchMode(String term, TermMatchMode matchMode);
}
