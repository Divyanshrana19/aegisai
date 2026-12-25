# 04 — Detection, Normalisation & Policy Engine

## Bounded Normalisation (`TextNormalizer`)

Every transformation is bounded, non-recursive, and records exact `[originalStart, originalEnd)` character spans so masking replaces the original source characters rather than guessed offsets.

1. **Homoglyph folding**: Maps documented Cyrillic lookalikes (`А, В, С, Е, Н, І, Ј, К, М, О, Р, Ѕ, Т, Х, У, З` and lowercase counterparts), Greek lookalikes (`Α, Β, Ε, Ζ, Η, Ι, Κ, Μ, Ν, Ο, Ρ, Τ, Υ, Χ, ο`), and fullwidth ASCII (`\uFF01`–`\uFF5E`) to ASCII.
2. **Zero-width stripping**: Drops `\u200B`, `\u200C`, `\u200D`, `\uFEFF`, `\u00AD`, `\u2060` while extending the preceding in-token span so the masked range covers the entire obfuscated token.
3. **Unicode space and dash normalisation**: Folds NBSP/thin/ideographic spaces (`\u00A0`, `\u2000`–`\u200A`, `\u202F`, `\u205F`, `\u3000`) to `' '` and Unicode hyphens/dashes (`\u2010`–`\u2015`, `\u2212`) to `'-'`.
4. **Secondary leetspeak view**: Maps `0→O`, `1→I`, `3→E`, `4→A`, `5→S`, `7→T`, `@→A`, `$→S`, `!→I` **only** for `RESTRICTED_TERM` matching, preventing corruption of legitimate emails (`@`) or numeric identifiers.
5. **Non-recursive Base64 inspection (whole-token rule)**:
   - Minimum token length: **12 characters**, multiple of 4, non-pure-lowercase alphabetic.
   - Maximum decoded size: **4,096 bytes (4 KB)**; strict UTF-8 decoding with >=90% printable ASCII/whitespace ratio.
   - **No recursive decoding** (double-encoded payloads are intentionally not unpacked).
   - **Whole-token span rule**: any sensitive hit inside decoded content maps strictly to `[candidate.originalStart, candidate.originalEnd)` — the **entire original Base64 token** — never an estimated sub-span. Evidence tag: `BASE64_WHOLE_TOKEN`. Decoded content stays strictly in memory and is never logged.

## Supported Detector Catalogue (12 Categories)

| Category | Validation (when `enableValidation=true`) | Default Policy | Priority | Qualification |
|---|---|---|---|---|
| `AADHAAR_LIKE` | 12 digits, first digit `2–9`, Verhoeff D5 checksum, separator/card-extension guard | `MASK` | 90 | Format/checksum only; not identity proof |
| `PAN` | `[A-Z]{5}\d{4}[A-Z]`, 4th char in `ABCFGHLJPT`, spaced/homoglyph support | `MASK` | 90 | Format only |
| `PAYMENT_CARD` | 13–19 digits, Luhn checksum, separator-extension guard | `MASK` | 95 | Checksum only; not active card proof |
| `INDIAN_MOBILE` | Optional `+91`/`91`/`0` + `[6-9]\d{9}`, rejects single-repeated-digit dummies | `MASK` | 75 | May overlap numeric strings |
| `EMAIL` | Simplified RFC-lite format, rejects `..`/leading/trailing dots, matches before sentence-ending `.` | `MASK` | 70 | Simplified recogniser |
| `IFSC` | `[A-Z]{4}0[A-Z0-9]{6}` (literal `0` at index 4) | `MASK` | 70 | Format only; no bank directory lookup |
| `UPI_ID` | `local@handle` with no trailing dot and documented PSP handle allowlist | `MASK` | 80 | Handles evolve; allowlist documented in code |
| `API_CREDENTIAL` | `sk-proj-`, `sk-`, `rk_live_`, `AKIA`, `gh[pousr]_`, `AIza`, `xox[baprs]-`, `aegis_key_`, `Bearer ` | `BLOCK` | 100 | Known format patterns only |
| `JWT` | Three-segment `eyJ...` with valid JSON header containing `"alg"` or `"typ"` | `BLOCK` | 100 | Claims not decoded or trusted |
| `PRIVATE_KEY` | Bounded PEM block (<=4,096 chars) or `BEGIN ... PRIVATE KEY` header | `BLOCK` | 100 | Matched value redacted from logs |
| `HIGH_ENTROPY_CANDIDATE` | `len >= 20`, Shannon entropy `> 4.2` bits/char, >=2 char classes, skips URLs/UUIDs/digits/short hex | `MASK` | 60 | Heuristic only, not proof of secret |
| `RESTRICTED_TERM` | Admin DB terms (`EXACT`, `PHRASE`, `KEYWORD`) on primary + leetspeak views | `BLOCK` (per-term) | 98 | Keyword matching, not semantic AI defence |

## Checksum Algorithms

- **Verhoeff (D5)**: Uses standard dihedral multiplication table `VERHOEFF_D`, permutation table `VERHOEFF_P`, and inverse table `VERHOEFF_INV`. Detects 100% of single-digit substitutions and adjacent transpositions (verified exhaustively in `ChecksumsAndDetectorsTest`).
- **Luhn (mod 10)**: Standard right-to-left doubling check over 13–19 ASCII digits.
- **Shannon entropy**: \(H(X) = -\sum p_i \log_2 p_i\) computed over character frequencies in bits/char.

## Deterministic Overlap Resolution & Policy Precedence (`PolicyEngine`)

1. If `PolicyRuleSnapshot.forcedOverrideAction()` is non-null (used strictly by isolated Canary Policy Replay), every detection receives that forced action — ensuring `RESTRICTED_TERM` overrides cannot leak stale actions into replay.
2. Disabled category rules resolve to `ALLOW` with reason `RULE_DISABLED_<CATEGORY>`.
3. Candidates are sorted deterministically by `(startOffset asc, endOffset desc, severity desc, specificity desc, category asc)`.
4. Overlapping intervals are grouped using strict overlap (`next.start < clusterEnd`). **Adjacent spans (`a.end == b.start`) stay separate.**
5. Within each cluster:
   - Winning action = highest severity (`BLOCK > MASK > ALLOW`).
   - Winning label = highest specificity among matches with the winning severity (`PRIVATE_KEY=100` down to `HIGH_ENTROPY_CANDIDATE=30`), preserving all contributing detections in `evidence`.
   - Each cluster emits **one** replacement span so original characters are never replaced twice.
6. Overall request verdict = highest severity across all resolved clusters (`ALLOW` if empty).
