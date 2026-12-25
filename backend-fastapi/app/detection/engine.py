from __future__ import annotations

import time

from app.detection.contextual import detect_contextual_entities, detect_custom_patterns
from app.detection.models import (
    CustomPatternRule,
    Detection,
    DetectionConfig,
    DetectionResult,
    RestrictedTermRule,
)
from app.detection.patterns import detect_all_structured, detect_restricted_terms
from app.normalization.normalizer import (
    DEFAULT_BASE64_MAX_DECODED_BYTES,
    DEFAULT_BASE64_MIN_CHARS,
    NormalizationConfig,
    TextNormalizer,
)


class DetectionEngine:
    """Modular detection orchestrator: structured + contextual + restricted terms + custom patterns."""

    def __init__(self, normalizer: TextNormalizer | None = None) -> None:
        self._normalizer = normalizer or TextNormalizer()

    def detect(
        self,
        text: str | None,
        config: DetectionConfig,
        restricted_terms: list[RestrictedTermRule],
        custom_patterns: list[CustomPatternRule] | None = None,
    ) -> DetectionResult:
        start_ns = time.perf_counter_ns()
        safe_input = "" if text is None else text
        if not safe_input:
            return DetectionResult([], time.perf_counter_ns() - start_ns, 0)

        norm_cfg = NormalizationConfig.full() if config.enable_normalization else NormalizationConfig.disabled()
        normalized = self._normalizer.normalize(safe_input, norm_cfg)
        raw: list[Detection] = []

        # 1. Primary view: structured recognisers + entropy heuristic + restricted terms + contextual + custom
        detect_all_structured(
            safe_input, normalized.primary_view, config, "PRIMARY", None, None, None, raw
        )
        if config.enable_contextual:
            detect_contextual_entities(safe_input, normalized.primary_view, raw)
        if config.enable_restricted_terms:
            detect_restricted_terms(
                safe_input, normalized.primary_view, restricted_terms, "PRIMARY", None, None, None, raw
            )
        if config.enable_custom_patterns and custom_patterns:
            applicable = [
                p for p in custom_patterns
                if p.jurisdiction in ("GLOBAL", "ALL", config.jurisdiction)
            ]
            detect_custom_patterns(safe_input, normalized.primary_view, applicable, raw)

        # 2. Leetspeak view (restricted terms ONLY)
        if config.enable_normalization and config.enable_restricted_terms:
            detect_restricted_terms(
                safe_input, normalized.leetspeak_view, restricted_terms, "LEETSPEAK", None, None, None, raw
            )

        # 3. Non-recursive Base64 decoded candidates (whole-token span rule)
        b64_count = len(normalized.base64_candidates)
        if config.enable_normalization and b64_count > 0:
            inner_cfg = NormalizationConfig(
                enable_homoglyphs=True,
                enable_zero_width_strip=True,
                enable_spacing_collapse=True,
                enable_leetspeak=True,
                enable_base64=False,
                base64_min_chars=DEFAULT_BASE64_MIN_CHARS,
                base64_max_decoded_bytes=DEFAULT_BASE64_MAX_DECODED_BYTES,
            )
            for candidate in normalized.base64_candidates:
                inner_norm = self._normalizer.normalize(candidate.decoded_text, inner_cfg)
                detect_all_structured(
                    safe_input,
                    inner_norm.primary_view,
                    config,
                    "BASE64_DECODED",
                    candidate.original_start,
                    candidate.original_end,
                    "BASE64_WHOLE_TOKEN",
                    raw,
                )
                if config.enable_restricted_terms:
                    detect_restricted_terms(
                        safe_input,
                        inner_norm.primary_view,
                        restricted_terms,
                        "BASE64_DECODED",
                        candidate.original_start,
                        candidate.original_end,
                        "BASE64_WHOLE_TOKEN",
                        raw,
                    )
                    detect_restricted_terms(
                        safe_input,
                        inner_norm.leetspeak_view,
                        restricted_terms,
                        "BASE64_DECODED_LEETSPEAK",
                        candidate.original_start,
                        candidate.original_end,
                        "BASE64_WHOLE_TOKEN,LEETSPEAK",
                        raw,
                    )

        if config.enabled_categories is not None:
            raw = [d for d in raw if d.category in config.enabled_categories]

        deduped = _deduplicate_exact(raw)
        return DetectionResult(deduped, time.perf_counter_ns() - start_ns, b64_count)


def _deduplicate_exact(raw: list[Detection]) -> list[Detection]:
    best: dict[str, Detection] = {}
    for d in raw:
        override = d.term_action_override.value if d.term_action_override is not None else ""
        key = f"{d.category.value}:{d.start_offset}:{d.end_offset}:{override}"
        existing = best.get(key)
        if existing is None or _prefer_candidate(d, existing):
            best[key] = d
    result = list(best.values())
    result.sort(key=lambda x: (x.start_offset, -x.end_offset, x.category.value))
    return result


def _prefer_candidate(candidate: Detection, existing: Detection) -> bool:
    if candidate.confidence != existing.confidence:
        return candidate.confidence > existing.confidence
    if candidate.source_view == "PRIMARY" and existing.source_view != "PRIMARY":
        return True
    return False
