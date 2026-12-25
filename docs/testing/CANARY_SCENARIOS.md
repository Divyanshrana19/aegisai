# Canary Leakage Lab Scenarios (`C-01`–`C-08`)

Every scenario executes through the real `GatewayOrchestrator` pipeline using deterministic offline `MockLLM` only. All pass/fail statuses and stage badges are computed dynamically from actual execution results.

| ID | Name | Boundary Checked | Expected Verdict | Assertions Verified |
|---|---|---|---|---|
| `C-01` | Indian Identifier Masking | `OUTBOUND_AND_RESTORATION` | `MASK` | >=2 detections (Verhoeff Aadhaar-like + PAN), 0 originals in serialized JSON, provider invoked, >=2 restored |
| `C-02` | Contact Data & Repeat Tokenisation | `OUTBOUND_TOKEN_CONSISTENCY` | `MASK` | >=3 detections (repeated email + mobile), 0 originals in payload, exactly 2 unique tokens (reuse verified) |
| `C-03` | API Credential Block | `PRE_PROVIDER_BLOCK` | `BLOCK` | Blocked pre-provider, `providerInvoked=false`, `providerCallDelta=0` |
| `C-04` | Obfuscated Identifier Normalisation | `NORMALISATION_AND_SPAN_MAP` | `MASK` | >=3 detections (zero-width/en-dash Aadhaar, Cyrillic/fullwidth PAN, Base64 identifier), 0 originals leaked, `BASE64_WHOLE_TOKEN` evidence present |
| `C-05` | Restricted Term Policy | `PRE_PROVIDER_TERM_BLOCK` | `BLOCK` | Blocked pre-provider on seeded restricted codename, `providerCallDelta=0` |
| `C-06` | External-Context Response Leak | `INBOUND_RESPONSE_GUARD` | `MASK` | MockLLM injects seeded Aadhaar-like value not in prompt; ResponseGuard catches >=1 leak and delivers 0 canary plaintext |
| `C-07` | Forged Placeholder Rejection | `TOKEN_OWNERSHIP` | `ALLOW` | Forged `<PAN_TOKEN_FORGED...>` rejected (`restored=0`, `rejected>=1`), left unresolved |
| `C-08` | Expired Token Rejection | `VAULT_TTL_EXPIRY` | `MASK` | Vault entry purged/expired before restoration; `restored=0`, `rejected>=1`, 0 original email leaks in response |

## Isolated Policy Replay
Available for `C-01`–`C-05`: runs the selected synthetic prompt three isolated times with `forced_override_action` set to `ALLOW`, `MASK`, and `BLOCK` using `MockLLM` only. `ALLOW` explicitly labels policy-permitted exposure (not masking success) and redacts canary plaintext in the displayed preview while still counting exact surviving originals in the actual serialized payload.
