# APAC Cyber Intel — Compounding Triage Experience Memory

> **No-RAG operational memory:** Human-curated and patrol-appended false positives, normal business baselines, and rule-hardening exclusions stored as plain versioned Markdown. Patrol runs read this file *before* escalating leads, keeping alert noise and LLM token spend dropping across every cycle. Run `npm run ops:compact` to deduplicate, prune expired entries, and regenerate `public/rule-hardening-proposals.json`.

## Suppressed False-Positive Domains

<!-- Format: - `domain` | reason: ... | added: YYYY-MM-DD | source: patrol|analyst|seed -->
- `news.com` | reason: Generic news outlet frequently scraped in APAC headlines | added: 2026-12-10 | source: seed
- `google.com` | reason: Google News RSS redirector and search wrapper domain | added: 2026-12-10 | source: seed
- `reuters.com` | reason: Benign wire-service news domain cited in breach advisories | added: 2026-12-10 | source: seed
- `scmp.com` | reason: Benign Hong Kong news publisher referenced in APAC incident summaries | added: 2026-12-10 | source: seed
- `hk01.com` | reason: Benign Hong Kong news publisher referenced in APAC incident summaries | added: 2026-12-10 | source: seed
- `shattered.io` | reason: Benign SHA-1 collision research reference domain | added: 2026-12-10 | source: seed
- `aka.ms` | reason: Microsoft short-link redirector appearing in Sentinel/Defender advisories | added: 2026-12-22 | source: seed
- `learn.microsoft.com` | reason: Official Microsoft documentation cited in remediation notes | added: 2026-12-22 | source: seed
- `nvd.nist.gov` | reason: Official NIST NVD advisory link extracted alongside CVE IDs | added: 2026-12-22 | source: seed

## Suppressed False-Positive Hashes

<!-- Format: - `hash` | reason: ... | added: YYYY-MM-DD | source: patrol|analyst|seed -->
- `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` | reason: SHA-256 of empty 0-byte file (common parser artifact) | added: 2026-12-10 | source: seed
- `d41d8cd98f00b204e9800998ecf8427e` | reason: MD5 of empty 0-byte file (common parser artifact) | added: 2026-12-10 | source: seed
- `da39a3ee5e6b4b0d3255bfef95601890afd80709` | reason: SHA-1 of empty 0-byte file (common parser artifact) | added: 2026-12-10 | source: seed

## Suppressed False-Positive IPs

<!-- Format: - `ip` | reason: ... | added: YYYY-MM-DD | expires: YYYY-MM-DD | source: patrol|analyst|seed -->
- `127.0.0.1` | reason: Loopback address appearing in PoC snippets and curl examples | added: 2026-12-22 | source: seed
- `169.254.169.254` | reason: Cloud IMDS metadata IP commonly cited in SSRF advisories (not an attacker C2) | added: 2026-12-22 | source: seed

## Known Noisy KQL Rules & Business Exclusions

<!-- Format: - `rule_or_pattern` | surface: ... | benign_context: ... | exclusion_kql: ... | added: YYYY-MM-DD -->
- `vssadmin` | surface: Endpoint / EDR | benign_context: Scheduled nightly enterprise backup agents on dedicated backup servers (02:00-04:00 HKT) | exclusion_kql: | where not (DeviceName startswith "BKUP-" and InitiatingProcessAccountName == "svc_backup") | added: 2026-12-22
- `powershell` | surface: Endpoint / EDR | benign_context: Signed SCCM/Intune remediation scripts spawned by CcmExec.exe or IntuneManagementExtension.exe | exclusion_kql: | where not (InitiatingProcessFileName in~ ("CcmExec.exe", "IntuneManagementExtension.exe") and ProcessCommandLine has "-File") | added: 2026-12-22
- `Consent to application` | surface: Account Takeover / Identity | benign_context: Pre-approved enterprise SSO apps published by verified Microsoft/first-party tenants | exclusion_kql: | where not (TargetResources has_any ("Microsoft Teams", "Power BI", "SharePoint Online")) | added: 2026-12-22
- `DestinationPort == 11434` | surface: API / LLM Endpoint | benign_context: Internal air-gapped GPU inference VLAN hosting approved Ollama/vLLM model servers | exclusion_kql: | where not (SourceIP startswith "10.42." and DestinationIP startswith "10.42.") | added: 2026-12-22
- `curl` | surface: CI/CD & Supply Chain | benign_context: Ephemeral GitHub Actions / GitLab CI build runners pulling signed internal artifact mirrors | exclusion_kql: | where not (DeviceName startswith "ci-runner-" and ProcessCommandLine has "registry.internal") | added: 2026-12-22

## Compaction & Hygiene Log

<!-- Updated automatically by scripts/compact-experience.mjs -->
- `2026-12-22` | Seeded initial no-RAG compounding triage experience memory (9 domains, 3 hashes, 2 IPs, 5 rule exclusions).
