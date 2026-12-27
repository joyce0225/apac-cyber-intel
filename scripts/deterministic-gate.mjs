/**
 * Deterministic Gate & Counterexample Verification Suite
 * Implements:
 *   - #19 Deterministic Gate (hard pass/fail rules enforced in CI before deploy)
 *   - #10 Counterexample-driven testing (adversarial KQL/IOC payloads must be rejected)
 *   - #13 Idempotency checks (0 duplicate KQL bodies, 0 duplicate IDs, 0 duplicate IOCs)
 *   - #23 Evidence-based Acceptance (writes machine-readable `public/gate-evidence.json`)
 */
import fs from "node:fs";
import path from "node:path";

const PUBLIC_DIR = path.resolve("public");
const EMPTY_HASHES = new Set([
  "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  "d41d8cd98f00b204e9800998ecf8427e",
  "da39a3ee5e6b4b0d3255bfef95601890afd80709",
]);
const BENIGN_NEWS_DOMAINS = new Set(["news.com", "google.com", "shattered.io", "reuters.com", "scmp.com", "hk01.com"]);

const checks = [];
function record(name, passed, detail) {
  checks.push({ name, passed: Boolean(passed), detail });
  const icon = passed ? "PASS" : "FAIL";
  console.log(`[GATE ${icon}] ${name}: ${detail}`);
}

function readJson(filename) {
  const full = path.join(PUBLIC_DIR, filename);
  if (!fs.existsSync(full)) return null;
  return JSON.parse(fs.readFileSync(full, "utf8"));
}

function hasBalancedParens(code) {
  let depth = 0;
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < code.length; i++) {
    const ch = code[i];
    const prev = code[i - 1];
    if (ch === "'" && !inDouble && prev !== "\\") inSingle = !inSingle;
    else if (ch === '"' && !inSingle && prev !== "\\") inDouble = !inDouble;
    else if (!inSingle && !inDouble) {
      if (ch === "(") depth++;
      else if (ch === ")") depth--;
      if (depth < 0) return false;
    }
  }
  return depth === 0;
}

function lintKqlStrict(kql) {
  if (!kql || typeof kql !== "string") return "empty";
  const lines = kql.split(/\r?\n/).map((l) => l.trim()).filter((l) => l && !l.startsWith("//"));
  const code = lines.join("\n");
  if (code.length < 40) return "too_short";
  if (!code.includes("|")) return "missing_pipe";
  if (/\{\{[^}]+\}\}/.test(code)) return "unresolved_placeholder";
  if (/\bTimestamp\b/.test(code)) return "defender_timestamp_leak";
  if (lines.filter((l) => !/^let\s+/i.test(l)).length === 0) return "only_let";
  if (!hasBalancedParens(code)) return "unbalanced_parens";
  return null;
}

// 1. Counterexample-driven self-test (prove the gate catches bad KQL & empty hashes)
const counterexamples = [
  { name: "truncated_1line_let", kql: "let starttime = todatetime('{{StartTimeISO}}');", expectFail: true },
  { name: "unresolved_placeholder", kql: "SigninLogs | where TimeGenerated > todatetime('{{StartTimeISO}}') | take 10", expectFail: true },
  { name: "defender_timestamp", kql: "DeviceProcessEvents | where Timestamp > ago(1h) | project DeviceName", expectFail: true },
  { name: "unbalanced_parens", kql: "SecurityEvent | where TimeGenerated > ago(1h) and (EventID == 4688 | take 5", expectFail: true },
  { name: "valid_sentinel_kql", kql: "SigninLogs | where TimeGenerated > ago(24h) | where ResultType == 0 | take 10", expectFail: false },
];
const ceFailures = counterexamples.filter((ce) => Boolean(lintKqlStrict(ce.kql)) !== ce.expectFail);
record(
  "Counterexample Suite (#10)",
  ceFailures.length === 0,
  ceFailures.length === 0
    ? `${counterexamples.length}/${counterexamples.length} adversarial KQL counterexamples caught accurately`
    : `Failed: ${ceFailures.map((f) => f.name).join(", ")}`
);

// 2. Verify bootstrap.json
const bootstrap = readJson("bootstrap.json");
const incidents = bootstrap?.incidents || [];
const staleSurfaceInc = incidents.filter((i) => i.attack_surface === "Endpoint / Kernel").length;
record("Bootstrap Feed Freshness", incidents.length >= 20, `${incidents.length} APAC incidents (latest: ${incidents[0]?.reported_date || "n/a"})`);
record("Bootstrap Taxonomy Uniformity", staleSurfaceInc === 0, `Endpoint / Kernel leaks: ${staleSurfaceInc}`);

// 3. Verify kql-stream.json
const kqlStream = readJson("kql-stream.json");
const rules = kqlStream?.detections || [];
const kqlErrors = [];
const idSet = new Set();
const bodySet = new Set();
let dupIds = 0;
let dupBodies = 0;
let elasticLeaks = 0;
let staleSurfaceKql = 0;

for (const r of rules) {
  const err = lintKqlStrict(r.kql);
  if (err) kqlErrors.push(`${r.id}:${err}`);
  if (idSet.has(r.id)) dupIds++;
  idSet.add(r.id);
  const norm = String(r.kql || "").trim().replace(/\s+/g, " ").toLowerCase();
  if (bodySet.has(norm)) dupBodies++;
  bodySet.add(norm);
  if (/^elastic\b/i.test(String(r.platform || ""))) elasticLeaks++;
  if (r.attack_surface === "Endpoint / Kernel") staleSurfaceKql++;
}

record("KQL Volume Gate", rules.length >= 1000, `${rules.length} Sentinel KQL rules loaded`);
record("KQL Syntax & Linter Gate (#19)", kqlErrors.length === 0, kqlErrors.length === 0 ? `0 syntax/template/Timestamp errors across ${rules.length} rules` : `${kqlErrors.length} broken: ${kqlErrors.slice(0, 5).join(", ")}`);
record("KQL Idempotency Gate (#13)", dupIds === 0 && dupBodies === 0, `duplicate IDs: ${dupIds}, duplicate bodies: ${dupBodies}`);
record("KQL Platform & Taxonomy Gate", elasticLeaks === 0 && staleSurfaceKql === 0, `Elastic leaks: ${elasticLeaks}, Endpoint / Kernel leaks: ${staleSurfaceKql}`);

// 4. Verify ioc-stream.json
const iocStream = readJson("ioc-stream.json");
const iocs = iocStream?.iocs || [];
const emptyHashHits = iocs.filter((i) => EMPTY_HASHES.has(String(i.value || "").toLowerCase())).length;
const benignDomHits = iocs.filter((i) => i.type === "domain" && BENIGN_NEWS_DOMAINS.has(String(i.value || "").toLowerCase())).length;
const missingKqlIocs = iocs.filter((i) => !i.sentinel_kql || !i.sentinel_kql.includes("|")).length;
const iocKeySet = new Set();
let dupIocs = 0;
for (const i of iocs) {
  const k = `${i.type}:${String(i.value || "").toLowerCase()}`;
  if (iocKeySet.has(k)) dupIocs++;
  iocKeySet.add(k);
}

record("IOC Volume Gate", iocs.length >= 300, `${iocs.length} IOCs + ${(iocStream?.shodan_hunts || []).length} Shodan/Infra hunts`);
record("IOC Hygiene Gate (No Empty Hashes / Benign News)", emptyHashHits === 0 && benignDomHits === 0, `empty SHA256: ${emptyHashHits}, benign domains: ${benignDomHits}`);
record("IOC Sentinel Pivot & Idempotency Gate", missingKqlIocs === 0 && dupIocs === 0, `missing KQL pivots: ${missingKqlIocs}, duplicate IOCs: ${dupIocs}`);

// 5. AI SecOps Architecture Gates (Experience Memory, Scripts-Math/Agent-Prose, Dual-Layer Loop)
import { loadExperienceMemory } from "./lib/experience-memory.mjs";
import { validateOverviewProse, computeOverviewFacts } from "./generate-ops-overview.mjs";
import { buildIncrementalCarryForward } from "./forced-loop-runner.mjs";

const expPath = path.resolve("data/triage-experience.md");
const exp = loadExperienceMemory(expPath);
record(
  "No-RAG Experience Memory Gate",
  fs.existsSync(expPath) && exp.stats.parse_errors === 0 && exp.stats.total_entries >= 10,
  `${exp.stats.total_entries} active entries (${exp.stats.domains} domains, ${exp.stats.hashes} hashes, ${exp.stats.ips} IPs, ${exp.stats.rules} rules), parse errors: ${exp.stats.parse_errors}`
);

const opsOverview = readJson("ops-overview.json");
const opsFacts = readJson("ops-overview-facts.json");
if (opsOverview && opsFacts) {
  const ovCheck = validateOverviewProse({ headline_verdict: opsOverview.headline_verdict, sections: opsOverview.sections }, opsFacts);
  const fakeCheck = validateOverviewProse({ headline_verdict: "99999 hallucinated count", sections: { x: "99999" } }, opsFacts);
  record(
    "Scripts-Math / Agent-Prose Overview Gate",
    opsOverview.numbers_verified === true && ovCheck.valid && !fakeCheck.valid,
    ovCheck.valid && !fakeCheck.valid
      ? `Headline verified (${opsOverview.headline_verdict.length} chars); anti-hallucination validator caught 99999`
      : `Overview errors: ${ovCheck.errors.join("; ")}`
  );
} else {
  const synthFacts = computeOverviewFacts({ bootstrap, kqlStream, iocStream });
  const fakeCheck = validateOverviewProse({ headline_verdict: "99999 hallucinated count", sections: { x: "99999" } }, synthFacts);
  record("Scripts-Math / Agent-Prose Overview Gate", !fakeCheck.valid, `Run npm run ops:overview to emit artifacts; validator self-test=${!fakeCheck.valid}`);
}

const carryTest = buildIncrementalCarryForward([{ verdict: "clean", conclusion: "safe", incremental_discoveries: { routes: ["/x"] } }]);
record(
  "Dual-Layer Loop Conclusion Isolation Gate",
  !("verdict" in carryTest) && !("conclusion" in carryTest) && carryTest.routes.length === 1,
  "Prior verdicts/conclusions stripped from carry-forward payload"
);

// 5b. CI Network & Docker Resilience Gate (Permanent Rule in AGENTS.md #5)
const iocScriptSrc = fs.existsSync(path.resolve("scripts/extract-iocs-patterns.mjs"))
  ? fs.readFileSync(path.resolve("scripts/extract-iocs-patterns.mjs"), "utf8")
  : "";
const deployWorkflowSrc = fs.existsSync(path.resolve(".github/workflows/deploy-pages.yml"))
  ? fs.readFileSync(path.resolve(".github/workflows/deploy-pages.yml"), "utf8")
  : "";
const pkgJson = fs.existsSync(path.resolve("package.json"))
  ? JSON.parse(fs.readFileSync(path.resolve("package.json"), "utf8"))
  : {};
const resilienceIssues = [];
if (!iocScriptSrc.includes("RETRYABLE_HTTP_STATUS")) resilienceIssues.push("missing RETRYABLE_HTTP_STATUS in extract-iocs-patterns.mjs");
if (!iocScriptSrc.includes("loadCheckpointIocStream")) resilienceIssues.push("missing loadCheckpointIocStream fallback in extract-iocs-patterns.mjs");
if (!iocScriptSrc.includes("AbortSignal.timeout")) resilienceIssues.push("missing AbortSignal.timeout in extract-iocs-patterns.mjs");
if (!/docker pull[\s\S]*kustainer-linux|kustainer-linux[\s\S]*docker pull/.test(deployWorkflowSrc) || !/for\s+attempt\s+in/.test(deployWorkflowSrc)) {
  resilienceIssues.push("missing docker pull retry loop for kustainer-linux in deploy-pages.yml");
}
if (!fs.existsSync(path.resolve("tests/ioc-resilience.test.mjs"))) resilienceIssues.push("missing tests/ioc-resilience.test.mjs");
if (!String(pkgJson?.scripts?.["test:ops"] || "").includes("tests/ioc-resilience.test.mjs")) {
  resilienceIssues.push("tests/ioc-resilience.test.mjs not wired into package.json test:ops");
}
record(
  "CI Network & Docker Resilience Gate",
  resilienceIssues.length === 0,
  resilienceIssues.length === 0
    ? "HTTP 5xx retry/timeout + checkpoint fallback + Docker pull retry + unit tests enforced"
    : `Resilience rule violations: ${resilienceIssues.join("; ")}`
);

// 6. Write Evidence-based Acceptance receipt (#23)
const failedChecks = checks.filter((c) => !c.passed);
const evidence = {
  schema: "deterministic-gate-evidence/v1",
  verified_at: new Date().toISOString(),
  status: failedChecks.length === 0 ? "PASS" : "FAIL",
  passed_count: checks.length - failedChecks.length,
  failed_count: failedChecks.length,
  metrics: {
    apac_incidents: incidents.length,
    kql_rules: rules.length,
    kql_new_7d: kqlStream?.new_count || 0,
    iocs: iocs.length,
    shodan_hunts: (iocStream?.shodan_hunts || []).length,
    experience_entries: exp.stats.total_entries,
  },
  checks,
};

fs.mkdirSync(PUBLIC_DIR, { recursive: true });
fs.writeFileSync(path.join(PUBLIC_DIR, "gate-evidence.json"), JSON.stringify(evidence, null, 2) + "\n", "utf8");
console.log(`\n[GATE SUMMARY] ${evidence.status} (${evidence.passed_count}/${checks.length} checks passed) -> public/gate-evidence.json`);

if (failedChecks.length > 0) {
  process.exit(1);
}
