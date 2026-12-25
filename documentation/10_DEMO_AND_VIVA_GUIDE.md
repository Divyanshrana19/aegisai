# 10 — Demonstration Script, Viva Q&A & Acceptance Checklist

## Recommended 9-Step Live Demonstration (Offline MockLLM)

1. Sign in as `employee` (`Employee@Aegis2026!`) and open **AI workspace**.
2. Click **Indian IDs and contact** (synthetic Verhoeff-valid Aadhaar `4912 3456 7893`, PAN `ABCPK4321M`, UPI `arjun.v@okaxis`, repeated email `aarav.mehta@example.in`) and send.
3. Show the detected categories, exact offsets, validator statuses (`VERHOEFF_VALID`, `PAN_FORMAT_VALID`, `UPI_HANDLE_VALID`), reused email token placeholder, **Sanitised provider-bound payload**, and exact serialised JSON checked by Egress Guard (`0` originals leaked).
4. Show the **Inspected response** confirming authorised local restoration and the keyed HMAC-SHA-256 digest.
5. Sign out, sign in as `secadmin` (`Admin@Aegis2026!`), and open **Canary lab**.
6. Click **Run all 8 scenarios**. Highlight `C-03`/`C-05` (`provider delta = 0`), `C-04` (`BASE64_WHOLE_TOKEN`), `C-06` (external-context leak caught independently of prompt), `C-07` (forged token rejected), and `C-08` (expired token rejected).
7. Click **Replay** on `C-01` and compare **Allow** (`POLICY_PERMITTED_EXPOSURE — NOT masking`), **Mask** (`0` originals in payload), and **Block** (`+0` calls).
8. Open **Audit explorer**, expand a row to verify zero raw prompts/PII/responses, and export metadata CSV.
9. Open **Overview** and inspect the **Benchmark and ablation comparison** (or click **Run benchmark** to execute seed `20261210` live).

## Likely Viva Questions & Defensible Answers

| Question | Defensible Answer |
|---|---|
| Why no `PERSON` detection? | Deterministic Java cannot reliably detect arbitrary unseen names without an NLP model. Omitting NLP keeps local RAM small and claims defensible. |
| Why can a response leak a value never sent upstream? | `MockLlmProvider` includes a separately seeded external-context fixture modelling sensitive content returned by a KB or connected tool, testing inbound inspection independently. |
| Does Protectial stop employees opening ChatGPT directly? | No. It enforces only requests passing through the controlled internal workspace. |
| Is this zero-knowledge? | No. The gateway reads the original prompt in memory and temporarily holds an AES-GCM reversible mapping. It is a privacy-preserving gateway, not zero-knowledge. |
| Does Verhoeff/Luhn prove an ID or card is real? | No — mathematical format/checksum properties only, not issuance, ownership, or identity. |
| Does Protectial catch every prompt injection? | No — only configured patterns and seeded suspicious phrases. |
| Why use a mock provider? | Offline-capable, deterministic, zero-cost, and safe for deliberate leakage testing without exposing synthetic canary payloads to external APIs. |
| What is the novelty? | System-integration contribution: Indian-context deterministic detection, request-scoped AES-GCM reversible masking, two-sided boundary guards, and reproducible canary verification with ablation benchmarks. |

## Offline Fallback Protocol

If a live database cannot be launched during presentation, use screenshots and CSV exports captured from an actual prior run alongside [`08_CANARY_LAB_AND_BENCHMARK.md`](08_CANARY_LAB_AND_BENCHMARK.md), explicitly labelled as saved output from an earlier local execution.

## v1.1 Acceptance Checklist

- [x] Backend compiles cleanly and all 36 automated tests pass.
- [x] Frontend TypeScript typecheck and Vite production build succeed; all five screens + login work.
- [x] PostgreSQL 15 Flyway migrations execute cleanly from an empty database.
- [x] Session auth, Cookie CSRF, and `EMPLOYEE` / `SECURITY_ADMIN` RBAC enforced server-side.
- [x] All 12 detectors and bounded normalisation work with exact original-span mapping and whole-token Base64 rule.
- [x] Deterministic policy precedence (`BLOCK > MASK > ALLOW`) verified.
- [x] `BLOCK` decisions prevent provider invocation (0 calls).
- [x] `MASK` decisions produce sanitised payloads with consistent repeat-value token reuse.
- [x] `EgressGuard` checks exact serialised JSON payload and halts surviving originals (tested via injected defect).
- [x] `ResponseGuard` inspects before restoration and intercepts external-context test leaks.
- [x] `TokenVault` rejects forged, expired, tampered, wrong-category, cross-request, and cross-user tokens.
- [x] Audit tables, CSV exports, and logs contain zero raw prompts, PII, secrets, or decrypted mappings.
- [x] All 8 Canary Lab scenarios (`C-01`–`C-08`) pass through the real gateway pipeline.
- [x] Policy replay uses MockLLM only with distinct `ALLOW` / `MASK` / `BLOCK` outcomes.
- [x] 1,000-case fixed-seed benchmark executes reproducibly across baseline, full engine, and 2 ablations.
- [x] Offline demo requires zero internet, paid credentials, or external model services.
- [x] Full recursive documentation written in `documentation/` plus root `README.md`.
- [x] No dead buttons, placeholder views, or unimplemented required modules remain.
