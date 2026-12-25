package com.aegisai.gateway.audit;

import com.aegisai.gateway.policy.PolicyDecision;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;
import org.springframework.data.domain.PageRequest;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Persists and exports strictly metadata-only audit records (FR-13, FR-16, Section 11.1).
 * Raw prompts, PII, secrets, decrypted mappings, and full responses are NEVER accepted or stored.
 */
@Service
public class AuditService {

    public record CategoryCount(String category, long count) {}

    public record AuditDecisionMetadata(
            String category,
            String action,
            int startOffset,
            int endOffset,
            int spanLength,
            String validatorStatus,
            String normalizationEvidence,
            String reason
    ) {}

    public record AuditRecordInput(
            String requestId,
            long userId,
            String username,
            String userRole,
            String providerMode,
            boolean providerInvoked,
            List<PolicyDecision> decisions,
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

    private final AuditEventRepository repository;
    private final ObjectMapper objectMapper;

    public AuditService(AuditEventRepository repository, ObjectMapper objectMapper) {
        this.repository = repository;
        this.objectMapper = objectMapper;
    }

    @Transactional
    public AuditEventEntity record(AuditRecordInput input) {
        List<PolicyDecision> decisions = input.decisions() == null ? List.of() : input.decisions();

        Map<String, Long> counts = new LinkedHashMap<>();
        for (PolicyDecision d : decisions) {
            counts.merge(d.primaryCategory().name(), 1L, Long::sum);
        }
        List<CategoryCount> catCounts = counts.entrySet().stream()
                .map(e -> new CategoryCount(e.getKey(), e.getValue()))
                .toList();

        List<AuditDecisionMetadata> decisionMeta = decisions.stream()
                .map(d -> new AuditDecisionMetadata(
                        d.primaryCategory().name(),
                        d.action().name(),
                        d.startOffset(),
                        d.endOffset(),
                        d.endOffset() - d.startOffset(),
                        d.validatorStatus(),
                        d.normalizationEvidence(),
                        d.reason()
                ))
                .toList();

        AuditEventEntity entity = new AuditEventEntity(
                input.requestId(),
                input.userId(),
                input.username(),
                input.userRole(),
                input.providerMode(),
                input.providerInvoked(),
                toJson(catCounts),
                decisions.size(),
                toJson(decisionMeta),
                input.finalVerdict(),
                truncate(input.egressStatus(), 32),
                truncate(input.responseStatus(), 32),
                input.responseLeaksCaught(),
                input.tokenisedCount(),
                input.restoredCount(),
                Math.max(0L, input.latencyMs()),
                input.promptHmacDigest(),
                truncateNullable(input.errorCode(), 64)
        );
        return repository.save(entity);
    }

    public List<AuditEventEntity> search(String verdict, String query, int limit) {
        int safeLimit = Math.max(1, Math.min(limit, 500));
        String cleanVerdict = (verdict == null || verdict.isBlank() || "ALL".equalsIgnoreCase(verdict))
                ? "" : verdict.trim().toUpperCase(java.util.Locale.ROOT);
        String cleanQuery = (query == null || query.isBlank())
                ? "" : query.trim().toLowerCase(java.util.Locale.ROOT);
        return repository.search(cleanVerdict, cleanQuery, PageRequest.of(0, safeLimit));
    }

    public String exportMetadataCsv(String verdict, String query) {
        List<AuditEventEntity> rows = search(verdict, query, 500);
        StringBuilder sb = new StringBuilder();
        sb.append("request_id,timestamp,username,user_role,provider_mode,provider_invoked,")
          .append("final_verdict,detection_count,detection_categories,egress_status,")
          .append("response_status,response_leaks_caught,tokenised_count,restored_count,")
          .append("latency_ms,prompt_hmac_digest,error_code\n");
        for (AuditEventEntity e : rows) {
            sb.append(csvCell(e.getRequestId())).append(',')
              .append(csvCell(e.getCreatedAt().toString())).append(',')
              .append(csvCell(e.getUsername())).append(',')
              .append(csvCell(e.getUserRole())).append(',')
              .append(csvCell(e.getProviderMode())).append(',')
              .append(e.isProviderInvoked()).append(',')
              .append(csvCell(e.getFinalVerdict())).append(',')
              .append(e.getDetectionCount()).append(',')
              .append(csvCell(e.getDetectionCategoriesJson())).append(',')
              .append(csvCell(e.getEgressStatus())).append(',')
              .append(csvCell(e.getResponseStatus())).append(',')
              .append(e.getResponseLeaksCaught()).append(',')
              .append(e.getTokenisedCount()).append(',')
              .append(e.getRestoredCount()).append(',')
              .append(e.getLatencyMs()).append(',')
              .append(csvCell(e.getPromptHmacDigest() == null ? "" : e.getPromptHmacDigest())).append(',')
              .append(csvCell(e.getErrorCode() == null ? "" : e.getErrorCode()))
              .append('\n');
        }
        return sb.toString();
    }

    private String toJson(Object value) {
        try {
            return objectMapper.writeValueAsString(value);
        } catch (JsonProcessingException ex) {
            return "[]";
        }
    }

    private static String truncate(String s, int max) {
        if (s == null) return "UNKNOWN";
        return s.length() <= max ? s : s.substring(0, max);
    }

    private static String truncateNullable(String s, int max) {
        if (s == null) return null;
        return s.length() <= max ? s : s.substring(0, max);
    }

    public static String csvCell(String value) {
        String safe = value == null ? "" : value;
        // Neutralize spreadsheet formula injection
        if (!safe.isEmpty() && (safe.startsWith("=") || safe.startsWith("+") || safe.startsWith("-") || safe.startsWith("@"))) {
            safe = "'" + safe;
        }
        return "\"" + safe.replace("\"", "\"\"") + "\"";
    }
}
