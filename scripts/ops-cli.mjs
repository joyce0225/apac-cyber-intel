#!/usr/bin/env node
/**
 * Multica-Inspired CLI / Chat Ops Control Plane (`npm run ops`)
 *
 * Usage:
 *   node scripts/ops-cli.mjs status
 *   node scripts/ops-cli.mjs investigate "Traffic alert on HK-FIN-PC04 to 185.220.101.4 CVE-2025-0282"
 *   node scripts/ops-cli.mjs followup SEC-DEMO-001 "New EDR log with md5 d41d8cd98f00b204e9800998ecf8427e"
 *   node scripts/ops-cli.mjs patrol
 *   node scripts/ops-cli.mjs overview
 *   node scripts/ops-cli.mjs experience add domains noisy.example.com "Verified benign scanner"
 *   node scripts/ops-cli.mjs experience compact
 *   node scripts/ops-cli.mjs loop apac-api-llm-surface --passes 5
 *   node scripts/ops-cli.mjs skills list
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  DEFAULT_EXPERIENCE_PATH,
  appendExperienceEntry,
  compactExperienceMarkdown,
  loadExperienceMemory,
  writeFileAtomic,
} from "./lib/experience-memory.mjs";
import { SecOpsRouter, loadRepoDatasets, publishAgentOpsState, runScheduledPatrol } from "./secops-agent-team.mjs";
import { runDualLayerLoop } from "./forced-loop-runner.mjs";
import { buildOpsOverview } from "./generate-ops-overview.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

const BUILTIN_SKILLS = [
  { id: "external-enumeration", source: "src/data/purple-playbooks.ts", role: "11-phase passive ASM & Entra tenant correlation" },
  { id: "cloud-bucket-brute", source: "src/data/purple-playbooks.ts", role: "APAC cloud storage permutation sweep (AWS/OSS/OCI/GCS)" },
  { id: "endpoint-threat-hunt", source: "src/data/purple-playbooks.ts", role: "8-phase cross-OS read-only EDR/host hunt" },
  { id: "burpsuite-project-parser", source: "src/data/purple-playbooks.ts", role: "Offline NDJSON Burp/recon triage" },
  { id: "free-triager", source: "src/data/purple-playbooks.ts", role: "Prior-art dedup & decoupled severity vs confidence" },
  { id: "experience-compactor", source: "scripts/compact-experience.mjs", role: "No-RAG compounding FP memory & KQL rule-hardening flywheel" },
  { id: "secops-router-passthrough", source: "scripts/secops-agent-team.mjs", role: "Captain/Worker parallel fan-out & Router pass-through" },
  { id: "dual-layer-forced-loop", source: "scripts/forced-loop-runner.mjs", role: "5-pass multi-model loop stripping prior conclusions" },
  { id: "reporting-agent-overview", source: "scripts/generate-ops-overview.mjs", role: "Scripts-do-math + validated concise prose overview" },
];

function main() {
  const [cmd = "status", ...rest] = process.argv.slice(2);
  const datasets = loadRepoDatasets();

  if (cmd === "status" || cmd === "stats") {
    const exp = loadExperienceMemory(DEFAULT_EXPERIENCE_PATH);
    const state = publishAgentOpsState();
    console.log(JSON.stringify({
      repo: "apac-cyber-intel",
      datasets: {
        incidents: datasets.incidents.length,
        kql_rules: datasets.kqlRules.length,
        iocs: datasets.iocs.length,
      },
      experience_memory: exp.stats,
      agent_ops: state.metrics,
      skills_count: BUILTIN_SKILLS.length,
    }, null, 2));
    return;
  }

  if (cmd === "investigate") {
    const alert = rest.join(" ").trim();
    if (!alert) throw new Error('Usage: ops-cli.mjs investigate "<alert text>"');
    const router = new SecOpsRouter({ datasets });
    const task = router.dispatchNewAlert(alert);
    publishAgentOpsState();
    console.log(JSON.stringify({ task_id: task.id, category: task.route.category, workers: task.runs[0].workers.map((w) => w.worker), verdict: task.verdict }, null, 2));
    return;
  }

  if (cmd === "followup") {
    const [taskId, ...msgParts] = rest;
    const msg = msgParts.join(" ").trim();
    if (!taskId || !msg) throw new Error('Usage: ops-cli.mjs followup <task-id> "<log/note>"');
    const router = new SecOpsRouter({ datasets });
    const res = router.followUp(taskId, msg);
    publishAgentOpsState();
    console.log(JSON.stringify({ task_id: res.task.id, bypassed_router: res.bypassed_router, subscribed_worker: res.subscribed_worker, hash_sweep: Boolean(res.hash_sweep) }, null, 2));
    return;
  }

  if (cmd === "patrol") {
    const round = runScheduledPatrol({ datasets });
    const state = publishAgentOpsState();
    console.log(JSON.stringify({ round: round.round, total_leads_checked: round.total_leads_checked, suppressed_by_experience: round.suppressed_by_experience, router_calls_saved: state.metrics.router_calls_saved_passthrough }, null, 2));
    return;
  }

  if (cmd === "overview") {
    const { facts, overview } = buildOpsOverview();
    writeFileAtomic(path.join(ROOT, "public", "ops-overview-facts.json"), JSON.stringify(facts, null, 2) + "\n");
    writeFileAtomic(path.join(ROOT, "public", "ops-overview.json"), JSON.stringify(overview, null, 2) + "\n");
    console.log(JSON.stringify(overview, null, 2));
    return;
  }

  if (cmd === "experience") {
    const [sub = "stats", section, value, ...reasonParts] = rest;
    if (sub === "add") {
      if (!section || !value) throw new Error('Usage: ops-cli.mjs experience add <domains|hashes|ips|rules> <value> "<reason>"');
      const res = appendExperienceEntry(DEFAULT_EXPERIENCE_PATH, section, {
        value,
        reason: reasonParts.join(" ") || "Added via ops-cli",
        source: "analyst",
      });
      publishAgentOpsState();
      console.log(JSON.stringify({ added: res.added, stats: res.parsed.stats }, null, 2));
      return;
    }
    if (sub === "compact") {
      const raw = fs.readFileSync(DEFAULT_EXPERIENCE_PATH, "utf8");
      const res = compactExperienceMarkdown(raw);
      writeFileAtomic(DEFAULT_EXPERIENCE_PATH, res.markdown);
      console.log(JSON.stringify(res.stats, null, 2));
      return;
    }
    console.log(JSON.stringify(loadExperienceMemory(DEFAULT_EXPERIENCE_PATH).stats, null, 2));
    return;
  }

  if (cmd === "loop") {
    const passesIdx = rest.indexOf("--passes");
    const passes = passesIdx >= 0 ? Number(rest[passesIdx + 1]) || 5 : 5;
    const target = rest.find((a) => !a.startsWith("--") && a !== String(passes)) || "apac-api-llm-surface";
    const record = runDualLayerLoop({ target, passes, datasets });
    publishAgentOpsState();
    console.log(JSON.stringify({
      run_id: record.run_id,
      target: record.target,
      total_passes_executed: record.total_passes_executed,
      captain_reruns_triggered: record.captain_reruns_triggered,
      models_used: record.models_used,
      prior_conclusions_leaked: record.prior_conclusions_leaked,
      discovered_totals: record.discovered_totals,
    }, null, 2));
    return;
  }

  if (cmd === "skills") {
    console.log(JSON.stringify({ count: BUILTIN_SKILLS.length, skills: BUILTIN_SKILLS }, null, 2));
    return;
  }

  throw new Error(`Unknown ops command: ${cmd}. Use status|investigate|followup|patrol|overview|experience|loop|skills`);
}

main();
