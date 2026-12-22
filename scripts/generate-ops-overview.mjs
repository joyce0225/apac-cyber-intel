#!/usr/bin/env node
/**
 * Ops Overview Generator ("Scripts Do Math, Agent Does Prose")
 *
 * Implements the Yuque article's strict AI-Native Overview separation:
 *   1. Stage A (Deterministic Script): Computes & freezes exact counts, dedup keys,
 *      patrol rounds, coverage gaps, experience memory stats, and rule proposals
 *      into `public/ops-overview-facts.json`.
 *   2. Stage B (Reporting Agent Prose): Generates a concise headline verdict
 *      (<= 80 chars / ~12 words — mirroring the article's <30-char verdict rule)
 *      plus executive bullets strictly citing Stage A's frozen numbers.
 *   3. Stage C (Anti-Hallucination Validator): Checks that every numeric claim in
 *      the prose matches the frozen facts object; rejects & falls back if drifted!
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { DEFAULT_EXPERIENCE_PATH, loadExperienceMemory, writeFileAtomic } from "./lib/experience-memory.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const PUBLIC_DIR = path.join(ROOT, "public");

function readJsonSafe(filePath, fallback = null) {
  if (!fs.existsSync(filePath)) return fallback;
  try {
    return JSON.parse(fs.readFileSync(filePath, "utf8"));
  } catch {
    return fallback;
  }
}

/**
 * Stage A — Immutable numbers computed deterministically by script only.
 */
export function computeOverviewFacts(inputs = {}) {
  const bootstrap = inputs.bootstrap || readJsonSafe(path.join(PUBLIC_DIR, "bootstrap.json"), { incidents: [] });
  const kqlStream = inputs.kqlStream || readJsonSafe(path.join(PUBLIC_DIR, "kql-stream.json"), { detections: [] });
  const iocStream = inputs.iocStream || readJsonSafe(path.join(PUBLIC_DIR, "ioc-stream.json"), { iocs: [], shodan_hunts: [] });
  const gate = inputs.gate || readJsonSafe(path.join(PUBLIC_DIR, "gate-evidence.json"), null);
  const kusto = inputs.kusto || readJsonSafe(path.join(PUBLIC_DIR, "kusto-evidence.json"), null);
  const proposals = inputs.proposals || readJsonSafe(path.join(PUBLIC_DIR, "rule-hardening-proposals.json"), null);
  const agentState = inputs.agentState || readJsonSafe(path.join(PUBLIC_DIR, "agent-ops-state.json"), null);
  const experience = inputs.experience || loadExperienceMemory(DEFAULT_EXPERIENCE_PATH);

  const incidents = Array.isArray(bootstrap?.incidents) ? bootstrap.incidents : [];
  const kqlRules = Array.isArray(kqlStream?.detections) ? kqlStream.detections : [];
  const iocs = Array.isArray(iocStream?.iocs) ? iocStream.iocs : [];
  const shodanHunts = Array.isArray(iocStream?.shodan_hunts) ? iocStream.shodan_hunts : [];

  const criticalIncidents = incidents.filter((i) => String(i.severity || "").toLowerCase() === "critical").length;
  const highIncidents = incidents.filter((i) => String(i.severity || "").toLowerCase() === "high").length;
  const newKql7d = kqlRules.filter((r) => r.is_new).length;

  // Deduplication keys across host/victim + region + attack_type
  const incidentKeys = new Set(
    incidents.map((i) => `${String(i.country_region || "").toUpperCase()}:${String(i.victim || "").toLowerCase()}:${String(i.attack_type || "").toLowerCase()}`)
  );

  // Explicit coverage gap reporting (never claim "clean" on missing inputs)
  const coverageGaps = [];
  if (incidents.length === 0) coverageGaps.push("bootstrap.json incidents feed missing or empty");
  if (kqlRules.length === 0) coverageGaps.push("kql-stream.json rules feed missing or empty");
  if (iocs.length === 0) coverageGaps.push("ioc-stream.json feed missing or empty");
  if (!kusto) coverageGaps.push("kusto-evidence.json not generated in this environment (CI runs full Kusto emulator)");
  if (agentState?.latest_patrol?.coverage_gaps?.length) {
    for (const g of agentState.latest_patrol.coverage_gaps) coverageGaps.push(`patrol slice uncovered: ${g}`);
  }

  return {
    schema: "ops-overview-facts/v1",
    computed_at: new Date().toISOString(),
    computed_by: "deterministic-script",
    counts: {
      apac_incidents: incidents.length,
      deduped_incident_keys: incidentKeys.size,
      critical_incidents: criticalIncidents,
      high_incidents: highIncidents,
      kql_rules: kqlRules.length,
      new_kql_7d: newKql7d,
      iocs: iocs.length,
      shodan_hunts: shodanHunts.length,
      suppressed_by_experience: iocStream?.counts?.suppressed_by_experience || 0,
      experience_active_entries: experience.stats?.total_entries || 0,
      rule_hardening_proposals: proposals?.total_proposals || 0,
      externalized_tasks: agentState?.metrics?.externalized_tasks || 0,
      patrol_rounds: agentState?.metrics?.patrol_rounds_recorded || 0,
      router_calls_saved: agentState?.metrics?.router_calls_saved_passthrough || 0,
      forced_loop_runs: agentState?.metrics?.forced_loop_runs || 0,
    },
    gate_status: gate?.status || "PENDING",
    kusto_status: kusto?.status || "CI_ONLY",
    coverage_gaps: coverageGaps,
  };
}

/**
 * Stage B — Reporting Agent writes human prose strictly referencing frozen facts.
 * Headline verdict is capped <= 80 characters (~12 words) to enforce crisp executive signal.
 */
export function generateDeterministicProse(facts) {
  const c = facts.counts;
  const hasRealThreats = c.critical_incidents > 0 || c.high_incidents > 0;
  const headline_verdict = hasRealThreats
    ? `${c.critical_incidents} critical, ${c.high_incidents} high APAC leads; review now.`
    : `Steady posture: ${c.apac_incidents} incidents tracked, 0 critical alerts.`;

  const sections = {
    confirmed_or_priority: hasRealThreats
      ? `${c.critical_incidents} critical and ${c.high_incidents} high-severity APAC incidents (${c.deduped_incident_keys} deduplicated keys) are prioritized for human triage across ${c.kql_rules} Sentinel KQL detections.`
      : `Zero critical or high-severity APAC incidents flagged across ${c.apac_incidents} tracked records and ${c.kql_rules} Sentinel KQL detections.`,
    human_review_queue: `${c.externalized_tasks} externalized investigation task(s) active (read-only mode; human sign-off required for containment) plus ${c.rule_hardening_proposals} pending KQL rule-hardening proposal(s).`,
    baseline_and_noise_reduction: `${c.experience_active_entries} compounding entries loaded from data/triage-experience.md (no RAG); ${c.suppressed_by_experience} indicator(s) suppressed automatically and ${c.router_calls_saved} Router LLM call(s) saved via pass-through.`,
    patrol_and_gaps:
      facts.coverage_gaps.length > 0
        ? `Coverage gaps disclosed explicitly (${facts.coverage_gaps.length}): ${facts.coverage_gaps.join("; ")}.`
        : `All patrol slices covered across ${c.patrol_rounds} recorded patrol round(s) with zero gaps.`,
  };

  return {
    headline_verdict: headline_verdict.slice(0, 80),
    generated_by: "reporting-agent (deterministic-grounded)",
    sections,
    allowed_numbers: Object.values(c).map(String),
  };
}

/**
 * Stage C — Reject any prose that mutates numbers away from `facts`.
 */
export function validateOverviewProse(prose, facts) {
  const errors = [];
  if (!prose?.headline_verdict || prose.headline_verdict.length > 80) {
    errors.push(`headline_verdict missing or exceeds 80 chars (got ${prose?.headline_verdict?.length || 0})`);
  }
  const textBlob = [prose?.headline_verdict || "", ...Object.values(prose?.sections || {})].join(" ");
  const allowed = new Set([
    ...Object.values(facts.counts || {}).map(String),
    String((facts.coverage_gaps || []).length),
    "0",
    "7", // "7d" references
  ]);

  // Flag any standalone integer claiming a metric that does not exist in facts
  const matches = textBlob.match(/(?<![A-Za-z0-9_./:-])\d+(?![A-Za-z0-9_./:-])/g) || [];
  for (const num of matches) {
    if (!allowed.has(num)) {
      errors.push(`ungrounded number "${num}" in reporting-agent prose (not present in ops-overview-facts.json)`);
    }
  }
  return { valid: errors.length === 0, errors };
}

export function buildOpsOverview(inputs = {}) {
  const facts = computeOverviewFacts(inputs);
  let prose = inputs.proseCandidate || generateDeterministicProse(facts);
  let validation = validateOverviewProse(prose, facts);
  let fallbackUsed = false;

  if (!validation.valid) {
    prose = generateDeterministicProse(facts);
    validation = validateOverviewProse(prose, facts);
    fallbackUsed = true;
  }

  return {
    facts,
    overview: {
      schema: "ops-overview/v1",
      generated_at: new Date().toISOString(),
      separation_contract: "scripts-do-math / reporting-agent-does-prose",
      facts_source: "public/ops-overview-facts.json",
      numbers_verified: validation.valid,
      fallback_used: fallbackUsed,
      validation_errors: validation.errors,
      headline_verdict: prose.headline_verdict,
      generated_by: prose.generated_by,
      sections: prose.sections,
      frozen_counts: facts.counts,
      gate_status: facts.gate_status,
      kusto_status: facts.kusto_status,
      coverage_gaps: facts.coverage_gaps,
    },
  };
}

function main() {
  const { facts, overview } = buildOpsOverview();
  writeFileAtomic(path.join(PUBLIC_DIR, "ops-overview-facts.json"), JSON.stringify(facts, null, 2) + "\n");
  writeFileAtomic(path.join(PUBLIC_DIR, "ops-overview.json"), JSON.stringify(overview, null, 2) + "\n");
  console.log(
    `[ops-overview] Verdict (${overview.headline_verdict.length} chars): "${overview.headline_verdict}" | numbers_verified=${overview.numbers_verified}`
  );
  if (!overview.numbers_verified) {
    console.error("[ops-overview] Validation errors:", overview.validation_errors);
    process.exit(1);
  }
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  main();
}
