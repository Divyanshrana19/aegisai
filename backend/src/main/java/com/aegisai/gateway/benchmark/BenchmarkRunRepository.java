package com.aegisai.gateway.benchmark;

import java.util.List;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;

public interface BenchmarkRunRepository extends JpaRepository<BenchmarkRunEntity, Long> {
    List<BenchmarkRunEntity> findAllByOrderByCreatedAtDescIdDesc(Pageable pageable);
}
