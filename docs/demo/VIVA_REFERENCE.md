# Viva & Technical Defense Reference

## Core Questions & Grounded Answers
1. **Why a modular monolith in FastAPI instead of microservices or NLP sidecars?**
   Single-organisation academic prototype with bounded laptop resources; deterministic Python detectors keep latency sub-millisecond (`0.11 ms` median) with full explainability and zero heavy model weights or Redis/Kafka overhead.
2. **Is the system zero-knowledge?**
   **No.** The gateway transiently decrypts masked spans in RAM for egress verification and restoration. AES-256-GCM protects vault entries against undetected tampering inside the vault and binds ciphertexts via AAD to `request_id|user_id|token_id`, but host/memory compromise remains a residual risk.
3. **Why does Base64 map findings to the entire encoded token?**
   Character offsets inside decoded bytes do not map linearly to Base64 characters. Mapping to the whole encoded token prevents partial leaks and keeps decoding bounded (12-char min, 4 KB max, non-recursive).
4. **Why must response inspection happen before token restoration?**
   To intercept sensitive values introduced externally by the provider (`C-06`) before legitimate placeholders are restored — preventing provider-injected leaks or forged placeholder tricks (`C-07`).
5. **Why separate keys for TokenVault and Audit HMAC?**
   Domain separation: compromising the audit digest key cannot decrypt active AES-256-GCM vault ciphertexts, and vice versa. Startup enforces distinct values when both are configured.
6. **Why does `ALLOW` policy replay matter?**
   It demonstrates **policy-permitted exposure** on the exact same prompt vs `MASK` and `BLOCK` — proving security behavior comes from live policy rules, not hardcoded demos.
7. **What are the honest scope limits?**
   No free-text `PERSON`/NER, no real RAG (synthetic fixture only), no universal prompt-injection defense, no interception of external ChatGPT/Gemini apps, and synthetic benchmark metrics do not generalize automatically to real enterprise traffic.
