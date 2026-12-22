# APAC Cyber Intel — Agent Organization & Engineering Constitution

This repository adopts key autonomous engineering safeguards inspired by `koala73/worldmonitor` and resilient multi-agent operations:

## 1. Deterministic Gate (#19) — Non-Negotiable CI Blockers
Every commit and scheduled 30-minute sync MUST pass `npm run test:gate` (`scripts/deterministic-gate.mjs`) and `npm run build` before deploying to GitHub Pages:
- **Zero broken KQL**: Every rule in `public/kql-stream.json` must have a pipe operator (`|`), balanced parentheses, length ≥ 40, zero unresolved `{{...}}` placeholders, zero Defender `Timestamp` leaks, and zero Elastic/Kibana syntax leaks.
- **Zero false-positive IOCs**: `public/ioc-stream.json` must contain zero empty-file hashes (`SHA256("")`, `MD5("")`) and zero benign news domains.
- **Idempotency (#13)**: Zero duplicate KQL IDs, zero duplicate normalized KQL bodies, and zero duplicate IOC keys across repeated runs.
- **Evidence-based Acceptance (#23)**: Every run emits `public/gate-evidence.json` consumed by the live Watchdog badge on the dashboard.

## 2. Separation of Powers & Event Locks (#4, #6, #18)
When using `/swarm` to evolve this repository:
- **Event Lock (Strict File Ownership)**: Never assign two concurrent workers to the same file. Partition cleanly:
  - `pipeline` worker → `scripts/seed-apac-rss.mjs`, `scripts/extract-iocs-patterns.mjs`
  - `playbooks` worker → `src/data/*.ts`
  - `ui` / coordinator → `src/main.ts`, `src/styles.css`, `.github/workflows/*`
- **Twin / Adversarial Review (#4, #10)**: Pair feature builders with an independent read-only auditor that tries to break the output with counterexamples (`truncated YAML`, `empty hashes`, `dead feeds`, `timezone drift`).
- **No-Progress Circuit Breaker (#22)**: If a feed fails or a build check fails twice in a row with no forward progress, halt the loop, preserve the last-known-good checkpoint, and report the exact blocker.

## 3. Capability Accumulation (#12)
Every recurring defensive/purple-team workflow (e.g., `external-enumeration`, `cloud-bucket-brute`, `endpoint-threat-hunt`, `burpsuite-project-parser`, `free-triager`) is distilled into reusable TypeScript modules (`src/data/purple-playbooks.ts`) and machine-readable streams (`kql-stream.json`, `ioc-stream.json`, `gate-evidence.json`).

## 4. AI-Native SecOps & Dual-Layer Loop Architecture
Distilled from production AI SecOps & pentesting practice (*no buzzword innovation*):
- **Compounding Markdown Experience Memory (No RAG)**: `data/triage-experience.md` holds verified false positives, benign business baselines, and noisy KQL exclusion patterns. `scripts/extract-iocs-patterns.mjs` suppresses matching indicators across every live feed, and `scripts/compact-experience.mjs` deduplicates/prunes expired entries while emitting `public/rule-hardening-proposals.json`.
- **Scripts Do Math, Agent Does Prose**: `scripts/generate-ops-overview.mjs` freezes exact counts and coverage gaps into `public/ops-overview-facts.json` first; Reporting-Agent prose (`headline_verdict` <= 80 chars) is validated against those frozen numbers and rejected on any ungrounded integer drift.
- **Externalized Task State & Router Pass-through**: `scripts/secops-agent-team.mjs` persists each investigation in `data/tasks/*.json` (read-only mode, HITL required for containment). Follow-up logs on an existing task bypass the Router LLM and route directly to the subscribed Worker (`router_calls_saved_passthrough`).
- **Dual-Layer Forced Loop (Safe Read-Only)**: `scripts/forced-loop-runner.mjs` runs multi-model passes (`deepseek-v4.1-flash` -> `glm-5`) carrying forward **only objective incremental discoveries** while stripping prior verdicts/conclusions to prevent confirmation bias, plus bounded Captain re-runs on shallow leads.
- **Control Plane CLI**: Operate locally via `npm run ops -- status|investigate|followup|patrol|overview|experience|loop|skills`.
