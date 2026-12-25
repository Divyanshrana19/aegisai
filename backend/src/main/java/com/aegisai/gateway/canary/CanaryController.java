package com.aegisai.gateway.canary;

import com.aegisai.gateway.auth.AegisUserDetails;
import com.aegisai.gateway.canary.CanaryService.CanaryExecutionResult;
import com.aegisai.gateway.canary.CanaryService.PolicyReplayResponse;
import com.aegisai.gateway.canary.CanaryService.ScenarioCatalogItem;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import java.time.Instant;
import java.util.List;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/admin/canary")
@PreAuthorize("hasRole('SECURITY_ADMIN')")
public class CanaryController {

    private final CanaryService canaryService;

    public CanaryController(CanaryService canaryService) {
        this.canaryService = canaryService;
    }

    public record RunCanaryRequest(@Size(max = 16) String scenarioId) {}

    public record ReplayCanaryRequest(@NotBlank @Size(max = 16) String scenarioId) {}

    public record CanaryHistoryItem(
            Long id,
            String runGroupId,
            String scenarioId,
            String scenarioName,
            String configurationJson,
            String status,
            boolean passed,
            int outboundLeaks,
            int responseLeaks,
            boolean providerInvoked,
            String metricSummaryJson,
            Instant startedAt,
            long durationMs
    ) {}

    @GetMapping("/scenarios")
    public List<ScenarioCatalogItem> scenarios() {
        return canaryService.listCatalog();
    }

    @PostMapping("/run")
    public List<CanaryExecutionResult> run(
            @AuthenticationPrincipal AegisUserDetails principal,
            @RequestBody(required = false) @Valid RunCanaryRequest request
    ) {
        String scenarioId = request == null ? "ALL" : request.scenarioId();
        return canaryService.runScenarioOrAll(
                principal.getUserId(),
                principal.getUsername(),
                principal.getRole().name(),
                scenarioId
        );
    }

    @PostMapping("/replay")
    public PolicyReplayResponse replay(
            @AuthenticationPrincipal AegisUserDetails principal,
            @Valid @RequestBody ReplayCanaryRequest request
    ) {
        return canaryService.replayScenario(
                principal.getUserId(),
                principal.getUsername(),
                principal.getRole().name(),
                request.scenarioId()
        );
    }

    @GetMapping("/history")
    public List<CanaryHistoryItem> history(@RequestParam(defaultValue = "40") int limit) {
        return canaryService.recentHistory(limit).stream()
                .map(e -> new CanaryHistoryItem(
                        e.getId(), e.getRunGroupId(), e.getScenarioId(), e.getScenarioName(),
                        e.getConfigurationJson(), e.getStatus(), e.isPassed(),
                        e.getOutboundLeaks(), e.getResponseLeaks(), e.isProviderInvoked(),
                        e.getMetricSummaryJson(), e.getStartedAt(), e.getDurationMs()
                ))
                .toList();
    }
}
