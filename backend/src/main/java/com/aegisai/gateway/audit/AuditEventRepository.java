package com.aegisai.gateway.audit;

import java.util.List;
import java.util.Optional;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface AuditEventRepository extends JpaRepository<AuditEventEntity, Long> {
    Optional<AuditEventEntity> findByRequestId(String requestId);

    List<AuditEventEntity> findAllByOrderByCreatedAtDesc(Pageable pageable);

    long countByFinalVerdict(String finalVerdict);

    @Query("SELECT COALESCE(SUM(a.responseLeaksCaught), 0) FROM AuditEventEntity a")
    long sumResponseLeaksCaught();

    @Query("SELECT a FROM AuditEventEntity a WHERE "
            + "(:verdict = '' OR a.finalVerdict = :verdict) AND "
            + "(:search = '' OR LOWER(a.requestId) LIKE CONCAT('%', :search, '%') "
            + "OR LOWER(a.username) LIKE CONCAT('%', :search, '%') "
            + "OR LOWER(a.detectionCategoriesJson) LIKE CONCAT('%', :search, '%') "
            + "OR LOWER(a.egressStatus) LIKE CONCAT('%', :search, '%')) "
            + "ORDER BY a.createdAt DESC")
    List<AuditEventEntity> search(
            @Param("verdict") String verdict,
            @Param("search") String search,
            Pageable pageable
    );
}
