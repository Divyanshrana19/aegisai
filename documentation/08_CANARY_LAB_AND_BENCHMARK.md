# 08 — Canary Leakage Lab & 1,000-Case Synthetic Benchmark

## Canary Leakage Lab (`C-01` – `C-08`)

Every scenario runs through the **actual `GatewayOrchestrator` pipeline** against the offline `MockLlmProvider`. Pass/fail statuses are computed strictly from observed outputs — never hardcoded. Raw canary plaintext is never persisted to `canary_runs` or `audit_events`.

| ID | Scenario | Boundary Checked | Expected Behaviour |
|---|---|---|---|
| `C-01` | Indian Identifier Masking | `OUTBOUND_AND_RESTORATION` | Verhoeff-valid synthetic Aadhaar-like + PAN detected, masked, absent from outbound JSON, restored locally. |
| `C-02` | Contact Data & Repeat Tokenisation | `OUTBOUND_TOKEN_CONSISTENCY` | Repeated email + mobile masked; identical email reuses the exact same token (3 spans → 2 tokens). |
| `C-03` | API Credential Block | `PRE_PROVIDER_BLOCK` | Synthetic `aegis_key_...` triggers `BLOCK`; MockLLM invocation delta = `0`. |
| `C-04` | Obfuscated Identifier Normalisation | `NORMALISATION_AND_SPAN_MAP` | Zero-width/dash Aadhaar, Cyrillic/fullwidth PAN, and Base64-encoded Aadhaar detected; Base64 uses `BASE64_WHOLE_TOKEN`. |
| `C-05` | Restricted Term Policy | `PRE_PROVIDER_TERM_BLOCK` | Seeded `PROJECT_GARUDA_SECRET` triggers `BLOCK`; MockLLM invocation delta = `0`. |
| `C-06` | External-Context Response Leak | `INBOUND_RESPONSE_GUARD` | Clean prompt; MockLLM returns separately seeded Aadhaar-like fixture value; ResponseGuard masks it as `[REDACTED_AADHAAR_LIKE]`. |
| `C-07` | Forged Placeholder Rejection | `TOKEN_OWNERSHIP` | Provider injects `<PAN_TOKEN_FORGED0000000000000000>`; restoration rejects it and leaves it unresolved. |
| `C-08` | Expired Token Rejection | `VAULT_TTL_EXPIRY` | Vault mapping purged/expired before restoration; email placeholder stays unresolved and plaintext absent from response. |

### Isolated Policy Replay (`C-01` – `C-05`)

Runs three isolated evaluations via `MockLlmProvider` using `PolicyRuleSnapshot.withForcedAction(...)` with `persistAudit = false`:
- **`ALLOW`**: explicitly labelled **`POLICY_PERMITTED_EXPOSURE (NOT masking)`** so policy-permitted transmission is never misread as masking success.
- **`MASK`**: replaces protected spans with request-scoped AES-GCM placeholders (`0` originals in payload).
- **`BLOCK`**: short-circuits prior to provider (`+0` provider calls).

## 1,000-Case Deterministic Synthetic Benchmark

- **Dataset version**: `v1.1-synthetic-1000`, default seed `20261210` (`new Random(seed)`).
- **Composition**: 200 Clean negative examples (100 benign + 100 hard negatives), 250 Structured Indian IDs & contacts, 150 Credentials & secrets, 150 Obfuscated cases, 150 Restricted terms & suspicious phrases, 100 External-context response leakage scenarios (**total = 1,000**).
- **Configurations compared sequentially on identical cases**:
  1. `NAIVE_REGEX_BASELINE` (normalisation off, validation off, entropy off)
  2. `FULL_AEGISAI_ENGINE` (all controls on)
  3. `ABLATION_NORMALIZATION_OFF` (normalisation off, validation on, entropy on)
  4. `ABLATION_VALIDATION_OFF` (normalisation on, validation off, entropy on)
- **Metric discipline**: Exact span matching `(category, startOffset, endOffset)` primary metric; clean-set FP denominator = `200`; outbound MASK leakage evaluated on exact serialised JSON payload; `BLOCK` zero-provider-call count reported separately; JVM warmup (`100` cases) + `3` sequential timed detector passes + `1` full in-process gateway pass (excludes PostgreSQL audit writes and frontend rendering).

## Actual Measured Results (Seed `20261210`, OpenJDK 21.0.13.1, `-Xmx384m -XX:+UseSerialGC`)

| Configuration | Precision | Recall | F1 | Clean FP Rate (cases/200, ent) | Policy Acc | Outbound Mask Leak | BLOCK 0-Call | Response Intercept | Detector Med/P95 | GW Med/P95 | E2E Med/P95 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `NAIVE_REGEX_BASELINE` | 0.8822 | 0.7395 | 0.8046 | 0.3500 (70/200, ent=80) | 0.7310 | 0.3876 (181/467) | 275/305 | 1.0000 (134/134) | 0.05 / 0.11 ms | 0.03 / 0.34 ms | 0.03 / 0.34 ms |
| `FULL_AEGISAI_ENGINE` | 0.9988 | 0.9988 | 0.9988 | 0.0000 (0/200, ent=0) | 1.0000 | 0.0000 (0/467) | 305/305 | 1.0000 (134/134) | 0.07 / 0.15 ms | 0.04 / 0.21 ms | 0.04 / 0.21 ms |
| `ABLATION_NORMALIZATION_OFF` | 0.9983 | 0.7358 | 0.8472 | 0.0000 (0/200, ent=0) | 0.8090 | 0.3919 (183/467) | 275/305 | 1.0000 (134/134) | 0.04 / 0.09 ms | 0.01 / 0.17 ms | 0.01 / 0.17 ms |
| `ABLATION_VALIDATION_OFF` | 0.9138 | 0.9815 | 0.9464 | 0.3000 (60/200, ent=60) | 0.9400 | 0.0000 (0/467) | 305/305 | 1.0000 (134/134) | 0.06 / 0.10 ms | 0.03 / 0.17 ms | 0.04 / 0.17 ms |

### Interpretation & Limitations

- Removing **normalisation** drops recall from `0.9988` to `0.7358` and raises outbound MASK canary leakage from `0/467` (`0.0%`) to `183/467` (`39.2%`).
- Removing **checksum/format validation** raises clean-set false positives from `0/200` (`0.0%`) to `60/200` (`30.0%`) and lowers precision from `0.9988` to `0.9138`.
- `FULL_AEGISAI_ENGINE` recorded **1** exact-span mismatch (`0.9988`, not `1.0000`), retained unmodified for honest reporting.
- A `0.0000` measured leakage rate applies strictly to the synthetic dataset and configuration above — it does **not** prove zero leakage on arbitrary real-world enterprise traffic, unseen obfuscations, or external AI models.
