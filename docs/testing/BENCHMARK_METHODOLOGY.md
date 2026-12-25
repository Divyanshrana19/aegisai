# Benchmark Methodology & Measured Results

- **Dataset version:** `v1.1-synthetic-1000`
- **Fixed seed:** `20261210`
- **Total cases:** `1,000` (200 Clean Negatives incl. 100 hard negatives, 250 Structured Indian IDs & contacts, 150 Credentials & secrets, 150 Obfuscated identifiers & secrets, 150 Restricted terms & suspicious instructions, 100 Response-side leakage fixtures).
- **Execution:** Sequential, warmed (`100` unmeasured warmup cases), `3` timed detector passes + `1` full in-process gateway pass per configuration. Excludes DB audit writes and browser rendering.
- **Primary entity metric:** Exact span and category matching (`category:startOffset:endOffset`).
- **Privacy:** Exports summary metrics and metadata only; zero protected plaintext.

## Measured FastAPI / Python 3.14.6 Results (`2026-12-25`)

| Configuration | Precision | Recall | F1 | Clean FP | Policy Acc | Outbound Mask Leak | Block 0-Calls | Resp Intercept | Det Med / P95 (ms) | E2E Med / P95 (ms) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `NAIVE_REGEX_BASELINE` | 0.8822 | 0.7395 | 0.8046 | 0.3500 (70/200) | 0.7310 | 0.3876 (181/467) | 275/305 | 1.0000 (134/134) | 0.06 / 0.08 | 0.01 / 0.24 |
| `FULL_AEGISAI_ENGINE` | 0.9975 | 0.9975 | 0.9975 | 0.0000 (0/200) | 1.0000 | 0.0000 (0/467) | 305/305 | 1.0000 (134/134) | 0.11 / 0.17 | 0.03 / 0.24 |
| `ABLATION_NORMALIZATION_OFF` | 0.9967 | 0.7358 | 0.8466 | 0.0000 (0/200) | 0.8090 | 0.3897 (182/467) | 275/305 | 1.0000 (134/134) | 0.07 / 0.13 | 0.02 / 0.24 |
| `ABLATION_VALIDATION_OFF` | 0.9126 | 0.9802 | 0.9452 | 0.3000 (60/200) | 0.9400 | 0.0000 (0/467) | 305/305 | 1.0000 (134/134) | 0.11 / 0.16 | 0.03 / 0.24 |

> **Honest caveat:** These figures describe this fixed-seed **synthetic** dataset only. A `0.0%` measured leakage rate applies strictly to the tested synthetic cases and baseline policy — it does not prove zero leakage on real enterprise traffic, unseen obfuscations, or arbitrary free-text `PERSON` names.
