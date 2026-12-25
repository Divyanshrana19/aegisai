package com.aegisai.gateway.canary;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;

/**
 * Metadata-only persisted record of a Canary Leakage Lab execution (Section 11.2).
 * Raw canary values stay in short-lived runner memory/fixtures only, never in this table.
 */
@Entity
@Table(name = "canary_runs")
public class CanaryRunEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "run_group_id", nullable = false, length = 64)
    private String runGroupId;

    @Column(name = "scenario_id", nullable = false, length = 16)
    private String scenarioId;

    @Column(name = "scenario_name", nullable = false, length = 128)
    private String scenarioName;

    @Column(name = "configuration_json", nullable = false, columnDefinition = "TEXT")
    private String configurationJson;

    @Column(nullable = false, length = 24)
    private String status;

    @Column(nullable = false)
    private boolean passed;

    @Column(name = "outbound_leaks", nullable = false)
    private int outboundLeaks;

    @Column(name = "response_leaks", nullable = false)
    private int responseLeaks;

    @Column(name = "provider_invoked", nullable = false)
    private boolean providerInvoked;

    @Column(name = "metric_summary_json", nullable = false, columnDefinition = "TEXT")
    private String metricSummaryJson;

    @Column(name = "started_at", nullable = false)
    private Instant startedAt = Instant.now();

    @Column(name = "duration_ms", nullable = false)
    private long durationMs;

    protected CanaryRunEntity() {}

    public CanaryRunEntity(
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
    ) {
        this.runGroupId = runGroupId;
        this.scenarioId = scenarioId;
        this.scenarioName = scenarioName;
        this.configurationJson = configurationJson;
        this.status = status;
        this.passed = passed;
        this.outboundLeaks = outboundLeaks;
        this.responseLeaks = responseLeaks;
        this.providerInvoked = providerInvoked;
        this.metricSummaryJson = metricSummaryJson;
        this.startedAt = startedAt;
        this.durationMs = durationMs;
    }

    public Long getId() { return id; }
    public String getRunGroupId() { return runGroupId; }
    public String getScenarioId() { return scenarioId; }
    public String getScenarioName() { return scenarioName; }
    public String getConfigurationJson() { return configurationJson; }
    public String getStatus() { return status; }
    public boolean isPassed() { return passed; }
    public int getOutboundLeaks() { return outboundLeaks; }
    public int getResponseLeaks() { return responseLeaks; }
    public boolean isProviderInvoked() { return providerInvoked; }
    public String getMetricSummaryJson() { return metricSummaryJson; }
    public Instant getStartedAt() { return startedAt; }
    public long getDurationMs() { return durationMs; }
}
