package com.aegisai.gateway.benchmark;

import com.aegisai.gateway.benchmark.BenchmarkService.BenchmarkRunSummary;
import java.nio.charset.StandardCharsets;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/admin/benchmark")
@PreAuthorize("hasRole('SECURITY_ADMIN')")
public class BenchmarkController {

    private final BenchmarkService benchmarkService;

    public BenchmarkController(BenchmarkService benchmarkService) {
        this.benchmarkService = benchmarkService;
    }

    public record RunBenchmarkRequest(Long seed) {}

    @PostMapping("/run")
    public BenchmarkRunSummary run(@RequestBody(required = false) RunBenchmarkRequest request) {
        long seed = (request == null || request.seed() == null)
                ? SyntheticBenchmarkGenerator.DEFAULT_SEED
                : request.seed();
        return benchmarkService.runAndPersist(seed);
    }

    @GetMapping("/results")
    public ResponseEntity<BenchmarkRunSummary> latestResults() {
        BenchmarkRunSummary summary = benchmarkService.getLatestResults();
        if (summary == null) {
            return ResponseEntity.noContent().build();
        }
        return ResponseEntity.ok(summary);
    }

    @GetMapping("/export")
    public ResponseEntity<byte[]> exportCsv() {
        String csv = benchmarkService.exportLatestCsv();
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"protectial-benchmark-results.csv\"")
                .contentType(new MediaType("text", "csv", StandardCharsets.UTF_8))
                .body(csv.getBytes(StandardCharsets.UTF_8));
    }
}
