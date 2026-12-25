# Protectial — Indian-Context AI Privacy Gateway with Canary Leakage Verification

**Protectial** (`v1.1`) is a local-first, single-organisation academic prototype of an application-layer AI privacy gateway built with **Java 21 / Spring Boot 3.2**, **React 18 / TypeScript / Vite / Tailwind CSS**, **PostgreSQL 15**, and a deterministic offline **MockLLM** provider.

It inspects prompts submitted through its controlled internal workspace, detects supported Indian-context structured identifiers and common secrets deterministically in Java, applies configurable `ALLOW` / `MASK` / `BLOCK` policies (`BLOCK > MASK > ALLOW`), encrypts masked spans in an ephemeral in-memory **AES-256-GCM** `TokenVault`, verifies the exact final serialised provider-bound JSON payload at egress, inspects provider responses strictly before authorised restoration, and provides a reproducible **Canary Leakage Lab (`C-01`–`C-08`)** plus a **1,000-case fixed-seed benchmark**.

> **Honest Scope Notice**: Protectial is **not** zero-knowledge, **not** a certified DLP/CASB product, and does **not** perform arbitrary free-text `PERSON`/NER detection, universal prompt-injection defence, or interception of independent AI apps. See [`documentation/09_TESTING_OPERATIONS_AND_RUNBOOK.md`](documentation/09_TESTING_OPERATIONS_AND_RUNBOOK.md).

## Quick Start (Offline, Bounded RAM)

```powershell
# 1. Start PostgreSQL 15 Alpine (single container, 256 MB cap)
docker compose -f docker-compose.yml up -d

# 2. Build & run Spring Boot backend (-Xmx384m -XX:+UseSerialGC)
$env:JAVA_HOME = 'C:\Users\divya\tools\jdk-21'
$env:MAVEN_OPTS = '-Xmx384m -XX:+UseSerialGC'
C:\Users\divya\tools\maven\bin\mvn.cmd -o -B -f backend\pom.xml -DskipTests package
C:\Users\divya\tools\jdk-21\bin\java.exe -Xmx384m -XX:+UseSerialGC -jar backend\target\aegisai-gateway-1.0.0-SNAPSHOT.jar

# 3. Start Vite frontend (port 5173; proxies /api -> http://localhost:8080)
Set-Location frontend
$env:PATH = 'C:\Users\divya\tools\node;' + $env:PATH
C:\Users\divya\tools\node\npm.cmd run dev
```

Open **http://localhost:5173**. Local demo accounts (BCrypt-hashed at startup; overridable via env vars):
- `employee` / `Employee@Aegis2026!` — Overview and AI workspace
- `secadmin` / `Admin@Aegis2026!` — All five screens including Canary lab, Audit explorer, Policy manager, and Benchmark

## Clean Shutdown

Press `Ctrl+C` in backend/frontend terminals, then:
```powershell
docker compose -f docker-compose.yml down
```

## Full Documentation

Start at [`documentation/00_INDEX.md`](documentation/00_INDEX.md) for the complete end-to-end documentation suite covering architecture, all 13 backend packages, detection/normalisation/policy internals, AES-256-GCM cryptography & audit hygiene, PostgreSQL schema & REST API contracts, frontend design tokens & screens, canary scenarios & actual measured 1,000-case benchmark results, operations runbook, and demo/viva guide.
