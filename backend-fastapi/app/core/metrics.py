from __future__ import annotations

import math
import threading
from collections import deque


class MetricsCollector:
    """Thread-safe in-process operational metrics (no PII, no prompts, bounded ring buffers)."""

    def __init__(self, max_samples: int = 500) -> None:
        self._lock = threading.Lock()
        self._counters: dict[str, int] = {
            "requests_total": 0,
            "verdict_allow": 0,
            "verdict_mask": 0,
            "verdict_block": 0,
            "verdict_error": 0,
            "egress_failures": 0,
            "response_leaks_caught": 0,
            "provider_calls": 0,
            "provider_errors": 0,
            "rag_ingestions": 0,
            "rag_queries": 0,
            "tool_allowed": 0,
            "tool_rejected": 0,
        }
        self._stage_samples: dict[str, deque[float]] = {}
        self._max_samples = max_samples

    def inc(self, name: str, delta: int = 1) -> None:
        with self._lock:
            self._counters[name] = self._counters.get(name, 0) + delta

    def observe_ms(self, stage: str, value_ms: float) -> None:
        with self._lock:
            buf = self._stage_samples.get(stage)
            if buf is None:
                buf = deque(maxlen=self._max_samples)
                self._stage_samples[stage] = buf
            buf.append(max(0.0, value_ms))

    def snapshot(self) -> dict[str, object]:
        with self._lock:
            counters = dict(self._counters)
            stage_latency: dict[str, dict[str, float]] = {}
            for stage, buf in self._stage_samples.items():
                if not buf:
                    continue
                vals = sorted(buf)
                stage_latency[stage] = {
                    "count": float(len(vals)),
                    "medianMs": round(_pct(vals, 0.50), 3),
                    "p95Ms": round(_pct(vals, 0.95), 3),
                }
        return {"counters": counters, "stageLatencies": stage_latency}


def _pct(sorted_vals: list[float], p: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = max(0, min(math.ceil(p * len(sorted_vals)) - 1, len(sorted_vals) - 1))
    return sorted_vals[idx]
