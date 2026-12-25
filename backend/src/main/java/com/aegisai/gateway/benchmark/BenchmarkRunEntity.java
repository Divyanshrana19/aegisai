package com.aegisai.gateway.benchmark;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;

/**
 * Reproducibility metadata and aggregate metrics for a benchmark configuration run (Section 11.2).
 * Never stores synthetic sensitive-looking plaintext in CSV or database records.
 */
@Entity
@Table(name = "benchmark_runs")
public class BenchmarkRunEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false)
    private long seed;

    @Column(name = "dataset_version", nullable = false, length = 32)
    private String datasetVersion;

    @Column(name = "engine_configuration", nullable = false, length = 64)
    private String engineConfiguration;

    @Column(name = "total_cases", nullable = false)
    private int totalCases;

    @Column(name = "metric_summary_json", nullable = false, columnDefinition = "TEXT")
    private String metricSummaryJson;

    @Column(name = "case_results_json", nullable = false, columnDefinition = "TEXT")
    private String caseResultsJson;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt = Instant.now();

    protected BenchmarkRunEntity() {}

    public BenchmarkRunEntity(
            long seed,
            String datasetVersion,
            String engineConfiguration,
            int totalCases,
            String metricSummaryJson,
            String caseResultsJson,
            Instant createdAt
    ) {
        this.seed = seed;
        this.datasetVersion = datasetVersion;
        this.engineConfiguration = engineConfiguration;
        this.totalCases = totalCases;
        this.metricSummaryJson = metricSummaryJson;
        this.caseResultsJson = caseResultsJson;
        this.createdAt = createdAt;
    }

    public Long getId() { return id; }
    public long getSeed() { return seed; }
    public String getDatasetVersion() { return datasetVersion; }
    public String getEngineConfiguration() { return engineConfiguration; }
    public int getTotalCases() { return totalCases; }
    public String getMetricSummaryJson() { return metricSummaryJson; }
    public String getCaseResultsJson() { return caseResultsJson; }
    public Instant getCreatedAt() { return createdAt; }
}
