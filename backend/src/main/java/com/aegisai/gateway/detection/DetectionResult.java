package com.aegisai.gateway.detection;

import java.util.List;

public record DetectionResult(
        List<Detection> detections,
        long detectorLatencyNanos,
        int base64CandidatesInspected
) {
    public DetectionResult {
        detections = List.copyOf(detections);
    }
}
