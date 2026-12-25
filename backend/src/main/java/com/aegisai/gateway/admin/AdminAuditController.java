package com.aegisai.gateway.admin;

import com.aegisai.gateway.audit.AuditEventEntity;
import com.aegisai.gateway.audit.AuditEventRepository;
import com.aegisai.gateway.audit.AuditService;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

@RestController
@RequestMapping("/api/admin/audit")
@PreAuthorize("hasRole('SECURITY_ADMIN')")
public class AdminAuditController {

    private final AuditService auditService;
    private final AuditEventRepository repository;

    public AdminAuditController(AuditService auditService, AuditEventRepository repository) {
        this.auditService = auditService;
        this.repository = repository;
    }

    public record AuditEventDto(
            Long id,
            String requestId,
            Long userId,
            String username,
            String userRole,
            Instant createdAt,
            String providerMode,
            boolean providerInvoked,
            String detectionCategoriesJson,
            int detectionCount,
            String policyDecisionsJson,
            String finalVerdict,
            String egressStatus,
            String responseStatus,
            int responseLeaksCaught,
            int tokenisedCount,
            int restoredCount,
            long latencyMs,
            String promptHmacDigest,
            String errorCode
    ) {}

    @GetMapping
    public List<AuditEventDto> listAuditEvents(
            @RequestParam(required = false) String verdict,
            @RequestParam(required = false) String search,
            @RequestParam(defaultValue = "100") int limit
    ) {
        return auditService.search(verdict, search, limit).stream()
                .map(AdminAuditController::toDto)
                .toList();
    }

    @GetMapping("/{id}")
    public AuditEventDto getAuditEvent(@PathVariable Long id) {
        AuditEventEntity entity = repository.findById(id)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Audit event not found"));
        return toDto(entity);
    }

    @GetMapping("/export")
    public ResponseEntity<byte[]> exportAuditCsv(
            @RequestParam(required = false) String verdict,
            @RequestParam(required = false) String search
    ) {
        String csv = auditService.exportMetadataCsv(verdict, search);
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"protectial-audit-metadata.csv\"")
                .contentType(new MediaType("text", "csv", StandardCharsets.UTF_8))
                .body(csv.getBytes(StandardCharsets.UTF_8));
    }

    private static AuditEventDto toDto(AuditEventEntity e) {
        return new AuditEventDto(
                e.getId(),
                e.getRequestId(),
                e.getUserId(),
                e.getUsername(),
                e.getUserRole(),
                e.getCreatedAt(),
                e.getProviderMode(),
                e.isProviderInvoked(),
                e.getDetectionCategoriesJson(),
                e.getDetectionCount(),
                e.getPolicyDecisionsJson(),
                e.getFinalVerdict(),
                e.getEgressStatus(),
                e.getResponseStatus(),
                e.getResponseLeaksCaught(),
                e.getTokenisedCount(),
                e.getRestoredCount(),
                e.getLatencyMs(),
                e.getPromptHmacDigest(),
                e.getErrorCode()
        );
    }
}
