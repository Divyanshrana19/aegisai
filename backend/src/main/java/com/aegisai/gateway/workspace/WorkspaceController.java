package com.aegisai.gateway.workspace;

import com.aegisai.gateway.audit.AuditEventEntity;
import com.aegisai.gateway.audit.AuditEventRepository;
import com.aegisai.gateway.auth.AegisUserDetails;
import com.aegisai.gateway.provider.MockLlmProvider;
import com.aegisai.gateway.tokenization.TokenVault;
import com.aegisai.gateway.workspace.GatewayOrchestrator.GatewayResult;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.springframework.data.domain.PageRequest;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api")
public class WorkspaceController {

    private final GatewayOrchestrator orchestrator;
    private final AuditEventRepository auditEventRepository;
    private final TokenVault tokenVault;
    private final MockLlmProvider mockLlmProvider;
    private final ObjectMapper objectMapper;

    public WorkspaceController(
            GatewayOrchestrator orchestrator,
            AuditEventRepository auditEventRepository,
            TokenVault tokenVault,
            MockLlmProvider mockLlmProvider,
            ObjectMapper objectMapper
    ) {
        this.orchestrator = orchestrator;
        this.auditEventRepository = auditEventRepository;
        this.tokenVault = tokenVault;
        this.mockLlmProvider = mockLlmProvider;
        this.objectMapper = objectMapper;
    }

    public record ChatRequest(@NotBlank @Size(max = 8000) String prompt) {}

    public record CategoryBreakdown(String category, long count) {}

    public record RecentActivityItem(
            String requestId,
            String timestamp,
            String verdict,
            int detectionCount,
            int responseLeaksCaught,
            String egressStatus,
            long latencyMs,
            String providerMode
    ) {}

    public record OverviewSummaryResponse(
            long totalRequests,
            long allowedCount,
            long maskedCount,
            long blockedCount,
            long errorCount,
            long responseLeaksCaught,
            long medianLatencyMs,
            long p95LatencyMs,
            String providerMode,
            long providerInvocationCount,
            int activeVaultEntries,
            String vaultKeySource,
            List<CategoryBreakdown> categoryBreakdown,
            List<RecentActivityItem> recentActivity
    ) {}

    @PostMapping("/chat")
    public GatewayResult chat(
            @AuthenticationPrincipal AegisUserDetails principal,
            @Valid @RequestBody ChatRequest request
    ) {
        return orchestrator.processPrompt(
                principal.getUserId(),
                principal.getUsername(),
                principal.getRole().name(),
                request.prompt()
        );
    }

    @GetMapping("/overview/summary")
    public OverviewSummaryResponse overviewSummary() {
        long total = auditEventRepository.count();
        long allowed = auditEventRepository.countByFinalVerdict("ALLOW");
        long masked = auditEventRepository.countByFinalVerdict("MASK");
        long blocked = auditEventRepository.countByFinalVerdict("BLOCK");
        long errors = auditEventRepository.countByFinalVerdict("ERROR");
        long responseLeaks = auditEventRepository.sumResponseLeaksCaught();

        List<AuditEventEntity> recent = auditEventRepository.findAllByOrderByCreatedAtDesc(PageRequest.of(0, 100));
        List<Long> latencies = new ArrayList<>();
        Map<String, Long> categoryTotals = new LinkedHashMap<>();

        for (AuditEventEntity e : recent) {
            latencies.add(e.getLatencyMs());
            try {
                List<Map<String, Object>> cats = objectMapper.readValue(
                        e.getDetectionCategoriesJson(),
                        new TypeReference<List<Map<String, Object>>>() {}
                );
                for (Map<String, Object> row : cats) {
                    String cat = String.valueOf(row.getOrDefault("category", "UNKNOWN"));
                    long c = row.get("count") instanceof Number n ? n.longValue() : 1L;
                    categoryTotals.merge(cat, c, Long::sum);
                }
            } catch (Exception ignored) {
                // Skip malformed metadata row without failing overview
            }
        }

        Collections.sort(latencies);
        long median = percentile(latencies, 0.50);
        long p95 = percentile(latencies, 0.95);

        List<CategoryBreakdown> breakdown = categoryTotals.entrySet().stream()
                .sorted(Map.Entry.<String, Long>comparingByValue().reversed())
                .map(e -> new CategoryBreakdown(e.getKey(), e.getValue()))
                .toList();

        List<RecentActivityItem> activity = recent.stream()
                .limit(10)
                .map(e -> new RecentActivityItem(
                        e.getRequestId(),
                        e.getCreatedAt().toString(),
                        e.getFinalVerdict(),
                        e.getDetectionCount(),
                        e.getResponseLeaksCaught(),
                        e.getEgressStatus(),
                        e.getLatencyMs(),
                        e.getProviderMode()
                ))
                .toList();

        return new OverviewSummaryResponse(
                total,
                allowed,
                masked,
                blocked,
                errors,
                responseLeaks,
                median,
                p95,
                mockLlmProvider.mode(),
                mockLlmProvider.getInvocationCount(),
                tokenVault.activeEntryCount(),
                tokenVault.getKeySource(),
                breakdown,
                activity
        );
    }

    private static long percentile(List<Long> sorted, double p) {
        if (sorted.isEmpty()) return 0L;
        int idx = (int) Math.ceil(p * sorted.size()) - 1;
        idx = Math.max(0, Math.min(idx, sorted.size() - 1));
        return sorted.get(idx);
    }
}
