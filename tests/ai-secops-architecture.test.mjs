import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  compactExperienceMarkdown,
  parseExperienceMarkdown,
  shouldSuppressIoc,
  appendExperienceEntry,
} from "../scripts/lib/experience-memory.mjs";
import { buildRuleHardeningProposals } from "../scripts/compact-experience.mjs";
import { SecOpsRouter, classifyAlertRoute, runScheduledPatrol } from "../scripts/secops-agent-team.mjs";
import { buildIncrementalCarryForward, runDualLayerLoop } from "../scripts/forced-loop-runner.mjs";
import { buildOpsOverview, computeOverviewFacts, validateOverviewProse } from "../scripts/generate-ops-overview.mjs";

test("experience memory parses valid entries, rejects malformed, dedupes & prunes expired", () => {
  const md = `
## Suppressed False-Positive Domains
- \`news.com\` | reason: News publisher | added: 2026-12-01 | source: seed
- \`news.com\` | reason: Duplicate | added: 2026-12-02 | source: patrol
- \`temp.example.com\` | reason: Old scan | added: 2026-01-01 | expires: 2026-06-01 | source: analyst
- \`not_a_valid_domain\` | reason: bad | added: 2026-12-01
## Suppressed False-Positive Hashes
- \`d41d8cd98f00b204e9800998ecf8427e\` | reason: empty md5 | added: 2026-12-01 | source: seed
- \`xyz123\` | reason: bad hash | added: 2026-12-01
## Known Noisy KQL Rules & Business Exclusions
- \`vssadmin\` | surface: Endpoint / EDR | benign_context: Backup | exclusion_kql: | where not (DeviceName startswith "BKUP-") | added: 2026-12-01
`;
  const parsed = parseExperienceMarkdown(md, { today: "2026-12-22" });
  assert.equal(parsed.domains.length, 1);
  assert.equal(parsed.domains[0].value, "news.com");
  assert.equal(parsed.expired.length, 1);
  assert.equal(parsed.hashes.length, 1);
  assert.equal(parsed.rules.length, 1);
  assert.equal(parsed.rules[0].exclusion_kql, '| where not (DeviceName startswith "BKUP-")');
  assert.equal(parsed.errors.length, 2);

  const sup = shouldSuppressIoc({ type: "domain", value: "NEWS.COM" }, parsed);
  assert.equal(sup.suppressed, true);

  const compacted = compactExperienceMarkdown(md, { today: "2026-12-22" });
  assert.match(compacted.markdown, /Compacted experience memory/);
  assert.doesNotMatch(compacted.markdown, /temp\.example\.com/);
});

test("experience memory atomic append is idempotent", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "apac-exp-"));
  const file = path.join(dir, "triage-experience.md");
  try {
    const r1 = appendExperienceEntry(file, "domains", { value: "scanner.internal.hk", reason: "Approved VA" });
    const r2 = appendExperienceEntry(file, "domains", { value: "scanner.internal.hk", reason: "Duplicate" });
    assert.equal(r1.added, true);
    assert.equal(r2.added, false);
    assert.equal(r2.parsed.domains.length, 1);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("rule-hardening flywheel matches KQL rules and produces exclusion diffs", () => {
  const exp = parseExperienceMarkdown(`
## Known Noisy KQL Rules & Business Exclusions
- \`vssadmin\` | surface: Endpoint / EDR | benign_context: Backup server | exclusion_kql: | where not (DeviceName startswith "BKUP-") | added: 2026-12-22
`);
  const kqlRules = [
    {
      id: "APAC-KQL-001",
      title: "Shadow copy deletion via vssadmin",
      attack_surface: "Endpoint / EDR",
      severity: "Critical",
      kql: "DeviceProcessEvents\n| where FileName == 'vssadmin.exe'\n| project DeviceName, FileName",
    },
  ];
  const out = buildRuleHardeningProposals(exp, kqlRules);
  assert.equal(out.total_proposals, 1);
  assert.equal(out.proposals[0].matched_rule_count, 1);
  assert.match(out.proposals[0].proposed_kql_diff, /BKUP-/);
  assert.ok(out.proposals[0].proposed_kql_diff.indexOf("BKUP-") < out.proposals[0].proposed_kql_diff.indexOf("| project"));
});

test("multi-agent router handles context-aware dispatch, parallel fan-out, and pass-through token savings", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "apac-tasks-"));
  try {
    const epRoute = classifyAlertRoute("EDR webshell alert on laptop HK-HR-PC01");
    assert.equal(epRoute.category, "endpoint");
    assert.ok(epRoute.skipped_workers.includes("ngsoc-sentinel-agent"));

    const router = new SecOpsRouter({
      tasksDir: dir,
      datasets: {
        kqlRules: [{ id: "APAC-KQL-001", title: "Beacon alert", attack_surface: "Edge Appliance / VPN", kql: "DeviceNetworkEvents | where RemoteIP == '185.220.101.4'" }],
        iocs: [{ id: "ioc-1", type: "ipv4", value: "185.220.101.4", threat_family: "TestC2" }],
        incidents: [],
      },
    });

    const task = router.dispatchNewAlert("Traffic alert from workstation HK-FIN-PC04 to 185.220.101.4");
    assert.equal(router.stats.router_llm_calls, 1);
    assert.equal(task.runs[0].workers.length, 3); // CIMS + NGSOC parallel + conditional EDR for PC!

    const fu = router.followUp(task.id, "Observed dropped md5 d41d8cd98f00b204e9800998ecf8427e");
    assert.equal(fu.bypassed_router, true);
    assert.equal(router.stats.router_llm_calls, 1);
    assert.equal(router.stats.router_calls_saved_passthrough, 1);
    assert.equal(fu.hash_sweep.hashes_pivoted, 1);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("dual-layer forced loop switches models, triggers captain reruns, and NEVER leaks prior conclusions", () => {
  const carry = buildIncrementalCarryForward([
    {
      conclusion: "CLEAN SAFE NOTHING FOUND",
      verdict: "benign",
      incremental_discoveries: { routes: ["/a"], endpoints: ["/e1"], params: ["id"], iocs: [], open_leads: ["check /a"] },
    },
  ]);
  assert.equal("conclusion" in carry, false);
  assert.equal("verdict" in carry, false);
  assert.deepEqual(carry.routes, ["/a"]);

  const rec = runDualLayerLoop({ target: "apac-api-llm-surface", passes: 5, persist: false });
  assert.equal(rec.prior_conclusions_leaked, false);
  assert.ok(rec.models_used.length >= 2);
  assert.equal(rec.models_used[0], "deepseek-v4.1-flash");
  assert.equal(rec.models_used[1], "glm-5");
  assert.ok(rec.total_passes_executed >= 5);
  assert.ok(rec.captain_reruns_triggered >= 1);
});

test("scripts-do-math / reporting-agent-does-prose validator catches hallucinated numbers", () => {
  const facts = computeOverviewFacts({
    bootstrap: { incidents: [{ id: "1", victim: "Acme", country_region: "HK", attack_type: "Ransomware", severity: "Critical" }] },
    kqlStream: { detections: [{ id: "K1", is_new: true }] },
    iocStream: { iocs: [{ type: "ipv4", value: "1.2.3.4" }], shodan_hunts: [] },
    gate: { status: "PASS" },
    kusto: { status: "PASS" },
    proposals: { total_proposals: 2 },
    agentState: { metrics: { externalized_tasks: 1, patrol_rounds_recorded: 3, router_calls_saved_passthrough: 4, forced_loop_runs: 1 } },
  });

  const badCheck = validateOverviewProse({
    headline_verdict: "999 critical breaches detected right now!",
    sections: { a: "Everything is 999 breaches." },
  }, facts);
  assert.equal(badCheck.valid, false);
  assert.ok(badCheck.errors.some((e) => e.includes("999")));

  const built = buildOpsOverview({
    bootstrap: { incidents: [{ id: "1", victim: "Acme", country_region: "HK", attack_type: "Ransomware", severity: "Critical" }] },
    kqlStream: { detections: [{ id: "K1", is_new: true }] },
    iocStream: { iocs: [{ type: "ipv4", value: "1.2.3.4" }], shodan_hunts: [] },
    proseCandidate: { headline_verdict: "8888 fake hallucinated alert count", sections: { a: "8888" } },
  });
  assert.equal(built.overview.fallback_used, true);
  assert.equal(built.overview.numbers_verified, true);
  assert.ok(built.overview.headline_verdict.length <= 80);
});

test("scheduled patrol runs cleanly against empty/mock data and reports coverage gaps", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "apac-patrol-"));
  try {
    const round = runScheduledPatrol({
      tasksDir: dir,
      patrolLogPath: path.join(dir, "patrol.json"),
      datasets: { incidents: [], iocs: [], kqlRules: [] },
    });
    assert.equal(round.round, 1);
    assert.equal(round.coverage_gaps.length, 4);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
