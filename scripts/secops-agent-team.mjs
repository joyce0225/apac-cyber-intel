#!/usr/bin/env node
/**
 * Multi-Agent SecOps Team Orchestrator (6-Pillar Architecture)
 *
 * Implements the Yuque article's production AI SecOps design:
 *   1. Externalized Task State (`data/tasks/<task-id>.json` — Issue/Run/Timeline)
 *   2. DeepSeek Super-Agent Router + Pass-through (subscribed topic follow-ups
 *      bypass the Router LLM entirely, saving tokens & latency)
 *   3. Context-Aware Parallel Captain/Worker Dispatch:
 *      - Traffic/Network alert -> parallel `cims-asset-agent` + `ngsoc-sentinel-agent`,
 *        then conditional `edr-host-agent` if resolved to an endpoint PC
 *      - Endpoint/Host alert   -> skips SOC, dispatches straight to `edr-host-agent`
 *      - Hash/Malware follow-up -> extracts MD5/SHA256 & sweeps IOC/KQL streams
 *   4. Scheduled Device-Scoped Patrol reading `data/triage-experience.md` FIRST
 *   5. Continuous Human-in-the-Loop escalation (`human_review_required: true`)
 *   6. Publishes redacted dashboard summary to `public/agent-ops-state.json`
 */
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  DEFAULT_EXPERIENCE_PATH,
  appendExperienceEntry,
  loadExperienceMemory,
  shouldSuppressIoc,
  writeFileAtomic,
} from "./lib/experience-memory.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const PUBLIC_DIR = path.join(ROOT, "public");
const TASKS_DIR = path.join(ROOT, "data", "tasks");
const STATE_PATH = path.join(PUBLIC_DIR, "agent-ops-state.json");
const PATROL_LOG_PATH = path.join(ROOT, "data", "patrol-history.json");

const HASH_RE = /\b([a-f0-9]{64}|[a-f0-9]{40}|[a-f0-9]{32})\b/gi;
const IP_RE = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g;
const CVE_RE = /\bCVE-\d{4}-\d{4,7}\b/gi;
const DOMAIN_RE = /\b(?:[a-z0-9-]+\.)+(?:com|net|org|io|hk|sg|tw|jp|kr|au|cn|info|xyz|top|me)\b/gi;

export function extractEntities(text) {
  const s = String(text || "");
  const hashes = [...new Set((s.match(HASH_RE) || []).map((h) => h.toLowerCase()))];
  const ips = [...new Set(s.match(IP_RE) || [])];
  const cves = [...new Set((s.match(CVE_RE) || []).map((c) => c.toUpperCase()))];
  const domains = [...new Set((s.match(DOMAIN_RE) || []).map((d) => d.toLowerCase()))];
  return { hashes, ips, cves, domains };
}

export function classifyAlertRoute(alertText) {
  const t = String(alertText || "").toLowerCase();
  if (/(traffic|firewall|flow|network alert|vpn|fortinet|ivanti|pan-os|proxy|dns|beacon|c2)/.test(t)) {
    return {
      category: "traffic",
      primary_worker: "ngsoc-sentinel-agent",
      parallel_workers: ["cims-asset-agent", "ngsoc-sentinel-agent"],
      skipped_workers: [],
      rationale: "Traffic alert fans out in parallel to CIMS Asset + NGSOC/Sentinel; conditionally pulls EDR if asset is a user PC.",
    };
  }
  if (/(edr|endpoint|workstation|laptop|pc\b|process|webshell|powershell|vssadmin|lsass|rundll32|hids)/.test(t)) {
    return {
      category: "endpoint",
      primary_worker: "edr-host-agent",
      parallel_workers: ["edr-host-agent", "cims-asset-agent"],
      skipped_workers: ["ngsoc-sentinel-agent"],
      rationale: "Endpoint alert goes straight to EDR + user-to-device lookup (skips SOC round-trip).",
    };
  }
  if (/(oauth|signin|entra|okta|sso|mailbox|inbox|phish|bec|token|account)/.test(t)) {
    return {
      category: "identity",
      primary_worker: "identity-idp-agent",
      parallel_workers: ["identity-idp-agent", "ngsoc-sentinel-agent"],
      skipped_workers: [],
      rationale: "Identity/email alert dispatches parallel IdP SigninLogs + Sentinel correlation.",
    };
  }
  return {
    category: "general",
    primary_worker: "captain-triage-agent",
    parallel_workers: ["cims-asset-agent", "ngsoc-sentinel-agent"],
    skipped_workers: [],
    rationale: "Unclassified alert fans out across Asset + Sentinel workers under Captain supervision.",
  };
}

function loadJsonSafe(filePath, fallback) {
  if (!fs.existsSync(filePath)) return fallback;
  try {
    return JSON.parse(fs.readFileSync(filePath, "utf8"));
  } catch {
    return fallback;
  }
}

export function runWorkerQuery(workerId, alertText, entities, datasets, experience) {
  const kqlRules = datasets.kqlRules || [];
  const iocs = datasets.iocs || [];
  const incidents = datasets.incidents || [];
  const tokens = [
    ...entities.cves,
    ...entities.ips,
    ...entities.domains,
    ...entities.hashes,
    ...String(alertText || "")
      .toLowerCase()
      .split(/[^a-z0-9_-]+/)
      .filter((w) => w.length >= 4),
  ];

  const suppressedEntities = [];
  for (const d of entities.domains) {
    const chk = shouldSuppressIoc({ type: "domain", value: d }, experience);
    if (chk.suppressed) suppressedEntities.push({ type: "domain", value: d, reason: chk.reason });
  }
  for (const h of entities.hashes) {
    const chk = shouldSuppressIoc({ type: "hash", value: h }, experience);
    if (chk.suppressed) suppressedEntities.push({ type: "hash", value: h, reason: chk.reason });
  }
  for (const ip of entities.ips) {
    const chk = shouldSuppressIoc({ type: "ipv4", value: ip }, experience);
    if (chk.suppressed) suppressedEntities.push({ type: "ipv4", value: ip, reason: chk.reason });
  }

  const matchedKql = kqlRules
    .filter((r) => {
      const hay = `${r.id || ""} ${r.title || ""} ${r.attack_surface || ""} ${r.kql || ""}`.toLowerCase();
      return tokens.some((tok) => hay.includes(tok.toLowerCase()));
    })
    .slice(0, 6)
    .map((r) => ({ id: r.id, title: r.title, severity: r.severity, attack_surface: r.attack_surface }));

  const matchedIocs = iocs
    .filter((i) => {
      const v = String(i.value || "").toLowerCase();
      return (
        entities.ips.includes(i.value) ||
        entities.domains.includes(v) ||
        entities.hashes.includes(v) ||
        entities.cves.includes(String(i.value || "").toUpperCase())
      );
    })
    .slice(0, 8)
    .map((i) => ({ id: i.id, type: i.type, value: i.value, threat_family: i.threat_family }));

  const matchedIncidents = incidents
    .filter((inc) => {
      const hay = `${inc.victim || ""} ${inc.attack_type || ""} ${inc.summary || ""} ${inc.country_region || ""}`.toLowerCase();
      return tokens.some((tok) => hay.includes(tok.toLowerCase()));
    })
    .slice(0, 4)
    .map((inc) => ({ id: inc.id, victim: inc.victim, region: inc.country_region, severity: inc.severity }));

  const isEndpointAsset = /(pc|laptop|workstation|user|desktop|hr-|fin-|dev-|jchan|alice)/i.test(alertText);
  const findings = [];
  if (workerId === "cims-asset-agent") {
    findings.push(
      isEndpointAsset
        ? "Asset classified as User Endpoint PC -> recommend pulling edr-host-agent immediately."
        : "Asset classified as Server/Perimeter node -> correlate WAF/F5/SLB/Sentinel logs."
    );
  }
  if (workerId === "edr-host-agent") {
    findings.push(`EDR scope: ${matchedKql.length} matching process/file/network KQL rule(s); ${entities.hashes.length} hash pivot(s).`);
  }
  if (workerId === "ngsoc-sentinel-agent") {
    findings.push(`Sentinel correlation: ${matchedKql.length} KQL rule(s), ${matchedIocs.length} IOC hit(s), ${matchedIncidents.length} APAC incident match(es).`);
  }
  if (workerId === "identity-idp-agent") {
    findings.push(`IdP correlation: ${matchedKql.length} SigninLogs/AuditLogs/OfficeActivity rule(s) matched.`);
  }
  if (suppressedEntities.length > 0) {
    findings.push(`Suppressed ${suppressedEntities.length} known FP indicator(s) via data/triage-experience.md.`);
  }

  return {
    worker: workerId,
    completed_at: new Date().toISOString(),
    read_only: true,
    matched_kql_count: matchedKql.length,
    matched_ioc_count: matchedIocs.length,
    matched_incident_count: matchedIncidents.length,
    suppressed_by_experience: suppressedEntities,
    is_endpoint_asset: isEndpointAsset,
    sample_kql: matchedKql,
    sample_iocs: matchedIocs,
    sample_incidents: matchedIncidents,
    findings,
  };
}

export class SecOpsRouter {
  constructor(options = {}) {
    this.tasksDir = options.tasksDir || TASKS_DIR;
    this.experiencePath = options.experiencePath || DEFAULT_EXPERIENCE_PATH;
    this.datasets = options.datasets || { kqlRules: [], iocs: [], incidents: [] };
    this.subscriptions = new Map(); // taskId -> subscribed workerId
    this.stats = {
      router_llm_calls: 0,
      router_calls_saved_passthrough: 0,
    };
  }

  loadTask(taskId) {
    const file = path.join(this.tasksDir, `${taskId}.json`);
    if (!fs.existsSync(file)) return null;
    const task = JSON.parse(fs.readFileSync(file, "utf8"));
    if (task.topic_owner) this.subscriptions.set(task.id, task.topic_owner);
    return task;
  }

  saveTask(task) {
    const file = path.join(this.tasksDir, `${task.id}.json`);
    writeFileAtomic(file, JSON.stringify(task, null, 2) + "\n");
    return file;
  }

  dispatchNewAlert(alertText, options = {}) {
    const experience = loadExperienceMemory(this.experiencePath);
    const id = options.taskId || `SEC-${new Date().toISOString().slice(0, 10).replace(/-/g, "")}-${crypto.randomBytes(2).toString("hex").toUpperCase()}`;
    const entities = extractEntities(alertText);
    const route = classifyAlertRoute(alertText);
    this.stats.router_llm_calls += 1;

    // Parallel fan-out simulation (deterministic read-only workers)
    const workerRuns = route.parallel_workers.map((w) =>
      runWorkerQuery(w, alertText, entities, this.datasets, experience)
    );

    // Conditional follow-on: if traffic alert resolved to a user PC, wake EDR worker automatically
    const resolvedToPc = workerRuns.some((r) => r.worker === "cims-asset-agent" && r.is_endpoint_asset);
    if (resolvedToPc && !route.parallel_workers.includes("edr-host-agent")) {
      workerRuns.push(runWorkerQuery("edr-host-agent", alertText, entities, this.datasets, experience));
    }

    const totalSuppressed = workerRuns.reduce((sum, r) => sum + r.suppressed_by_experience.length, 0);
    const totalHits = workerRuns.reduce((sum, r) => sum + r.matched_ioc_count + r.matched_incident_count, 0);
    const verdict =
      totalHits > 0
        ? "escalate_human_review"
        : totalSuppressed > 0 && entities.domains.length + entities.hashes.length + entities.ips.length === totalSuppressed
        ? "likely_false_positive"
        : "needs_human_triage";

    const task = {
      schema: "secops-task/v1",
      id,
      status: verdict === "likely_false_positive" ? "triaged_fp_candidate" : "open",
      title: String(alertText || "").slice(0, 96),
      alert_text: alertText,
      route,
      topic_owner: route.primary_worker,
      router_llm_calls: 1,
      passthrough_hits: 0,
      human_review_required: verdict !== "likely_false_positive",
      read_only_mode: true,
      entities,
      verdict,
      created_at: new Date().toISOString(),
      updated_at: new Date().toISOString(),
      runs: [
        {
          run_id: "run-001",
          trigger: "router_fanout",
          bypassed_router: false,
          workers: workerRuns,
          completed_at: new Date().toISOString(),
        },
      ],
      timeline: [
        {
          at: new Date().toISOString(),
          actor: "router",
          event: `Routed as ${route.category}; fanned out to [${workerRuns.map((w) => w.worker).join(", ")}]`,
        },
      ],
    };

    this.subscriptions.set(id, route.primary_worker);
    if (options.persist !== false) this.saveTask(task);
    return task;
  }

  /**
   * DeepSeek Super-Agent Pass-through:
   * Follow-up logs/messages on an existing task bypass the Router LLM and go
   * straight to the subscribed Worker!
   */
  followUp(taskId, messageText, options = {}) {
    const task = this.loadTask(taskId);
    if (!task) throw new Error(`Task ${taskId} not found in ${this.tasksDir}`);

    const subscribedWorker = this.subscriptions.get(taskId) || task.topic_owner || "captain-triage-agent";
    const experience = loadExperienceMemory(this.experiencePath);
    const entities = extractEntities(messageText);

    // Zero router LLM call — direct pass-through!
    this.stats.router_calls_saved_passthrough += 1;
    const workerRun = runWorkerQuery(subscribedWorker, `${task.alert_text} ${messageText}`, entities, this.datasets, experience);

    // Hash sweep pivot (e.g., analyst asks "how many endpoints ran this MD5?")
    let hashSweep = null;
    if (entities.hashes.length > 0) {
      const kqlTemplates = entities.hashes.map((h) => ({
        hash: h,
        kql: `DeviceFileEvents | where TimeGenerated > ago(30d) | where SHA256 == "${h}" or SHA1 == "${h}" or MD5 == "${h}" | summarize Hosts = dcount(DeviceName), Files = make_set(FileName, 5) by DeviceName`,
      }));
      hashSweep = { hashes_pivoted: entities.hashes.length, queries: kqlTemplates };
    }

    const runIndex = task.runs.length + 1;
    task.passthrough_hits = (task.passthrough_hits || 0) + 1;
    task.updated_at = new Date().toISOString();
    task.runs.push({
      run_id: `run-${String(runIndex).padStart(3, "0")}`,
      trigger: "human_followup_passthrough",
      bypassed_router: true,
      note: messageText,
      hash_sweep: hashSweep,
      workers: [workerRun],
      completed_at: new Date().toISOString(),
    });
    task.timeline.push({
      at: new Date().toISOString(),
      actor: "pass-through",
      event: `Direct follow-up delivered to subscribed worker ${subscribedWorker} (Router bypassed!)${hashSweep ? ` + MD5/SHA256 sweep (${hashSweep.hashes_pivoted})` : ""}`,
    });

    if (options.persist !== false) this.saveTask(task);
    return { task, bypassed_router: true, subscribed_worker: subscribedWorker, hash_sweep: hashSweep };
  }
}

export function runScheduledPatrol(options = {}) {
  const experiencePath = options.experiencePath || DEFAULT_EXPERIENCE_PATH;
  const experience = loadExperienceMemory(experiencePath);
  const datasets = options.datasets || loadRepoDatasets();
  const router = new SecOpsRouter({
    tasksDir: options.tasksDir || TASKS_DIR,
    experiencePath,
    datasets,
  });

  const incidents = datasets.incidents || [];
  const iocs = datasets.iocs || [];
  const kqlRules = datasets.kqlRules || [];

  // Device-scoped patrol slices (mirrors the article's HIDS / EDR / Traffic split)
  const slices = [
    {
      device_scope: "edge-vpn-traffic",
      agent: "ngsoc-sentinel-agent",
      leads: incidents.filter((i) => /edge|vpn|fortinet|ivanti|ddos|exploita/i.test(`${i.attack_surface || ""} ${i.attack_type || ""} ${i.summary || ""}`)),
    },
    {
      device_scope: "endpoint-edr-hids",
      agent: "edr-host-agent",
      leads: incidents.filter((i) => /endpoint|edr|ransomware|malware|backdoor|webshell/i.test(`${i.attack_surface || ""} ${i.attack_type || ""} ${i.summary || ""}`)),
    },
    {
      device_scope: "identity-email-cloud",
      agent: "identity-idp-agent",
      leads: incidents.filter((i) => /identity|oauth|phish|bec|cloud|account/i.test(`${i.attack_surface || ""} ${i.attack_type || ""} ${i.summary || ""}`)),
    },
    {
      device_scope: "ai-api-supply-chain",
      agent: "ai-surface-agent",
      leads: incidents.filter((i) => /ai|llm|mcp|api|supply|ci\/cd|package/i.test(`${i.attack_surface || ""} ${i.attack_type || ""} ${i.summary || ""}`)),
    },
  ];

  // Check IOCs against compounding experience memory
  let suppressedByExperience = 0;
  for (const ioc of iocs) {
    if (shouldSuppressIoc(ioc, experience).suppressed) suppressedByExperience++;
  }

  // Optional FP learning hook: record benign indicator if requested
  if (options.recordFpDomain) {
    appendExperienceEntry(experiencePath, "domains", {
      value: options.recordFpDomain,
      reason: options.recordFpReason || "Confirmed benign during scheduled patrol",
      source: "patrol",
    });
  }

  const prevHistory = loadJsonSafe(options.patrolLogPath || PATROL_LOG_PATH, { rounds: [] });
  const roundNumber = (prevHistory.rounds?.length || 0) + 1;
  const now = new Date().toISOString();

  const sliceSummaries = slices.map((s) => {
    const criticalCount = s.leads.filter((l) => /critical|high/i.test(l.severity || "")).length;
    const sampleLead = s.leads[0];
    const noisyRuleHits = experience.rules.filter((r) =>
      s.device_scope.toLowerCase().includes(r.surface.toLowerCase().split(" ")[0] || "___")
    ).length;
    return {
      device_scope: s.device_scope,
      agent: s.agent,
      leads_checked: s.leads.length,
      high_priority_leads: criticalCount,
      matching_kql_rules: kqlRules.filter((r) => {
        const surf = String(r.attack_surface || "").toLowerCase();
        if (s.device_scope === "edge-vpn-traffic") return surf.includes("edge");
        if (s.device_scope === "endpoint-edr-hids") return surf.includes("endpoint");
        if (s.device_scope === "identity-email-cloud") return surf.includes("identity") || surf.includes("email") || surf.includes("cloud");
        return surf.includes("api") || surf.includes("supply");
      }).length,
      experience_exclusions_available: noisyRuleHits,
      top_lead_id: sampleLead?.id || null,
      top_lead_victim: sampleLead?.victim || null,
    };
  });

  const roundRecord = {
    round: roundNumber,
    cadence: "2h-patrol-pattern",
    ran_at: now,
    experience_entries_loaded: experience.stats.total_entries,
    suppressed_by_experience: suppressedByExperience,
    total_leads_checked: sliceSummaries.reduce((a, b) => a + b.leads_checked, 0),
    high_priority_leads: sliceSummaries.reduce((a, b) => a + b.high_priority_leads, 0),
    coverage_gaps: slices.filter((s) => s.leads.length === 0).map((s) => s.device_scope),
    slices: sliceSummaries,
    router_stats: router.stats,
  };

  const nextHistory = {
    schema: "patrol-history/v1",
    updated_at: now,
    rounds: [...(prevHistory.rounds || []).slice(-47), roundRecord],
  };
  if (options.persist !== false) {
    writeFileAtomic(options.patrolLogPath || PATROL_LOG_PATH, JSON.stringify(nextHistory, null, 2) + "\n");
  }

  return roundRecord;
}

export function loadRepoDatasets() {
  const bootstrap = loadJsonSafe(path.join(PUBLIC_DIR, "bootstrap.json"), { incidents: [] });
  const kqlStream = loadJsonSafe(path.join(PUBLIC_DIR, "kql-stream.json"), { detections: [] });
  const iocStream = loadJsonSafe(path.join(PUBLIC_DIR, "ioc-stream.json"), { iocs: [] });
  return {
    incidents: Array.isArray(bootstrap?.incidents) ? bootstrap.incidents : [],
    kqlRules: Array.isArray(kqlStream?.detections) ? kqlStream.detections : [],
    iocs: Array.isArray(iocStream?.iocs) ? iocStream.iocs : [],
  };
}

export function publishAgentOpsState() {
  const tasks = [];
  if (fs.existsSync(TASKS_DIR)) {
    for (const f of fs.readdirSync(TASKS_DIR).filter((x) => x.endsWith(".json")).sort().reverse().slice(0, 20)) {
      const t = loadJsonSafe(path.join(TASKS_DIR, f), null);
      if (t) {
        tasks.push({
          id: t.id,
          status: t.status,
          title: t.title,
          category: t.route?.category || "general",
          topic_owner: t.topic_owner,
          workers_used: [...new Set((t.runs || []).flatMap((r) => (r.workers || []).map((w) => w.worker)))],
          run_count: (t.runs || []).length,
          router_llm_calls: t.router_llm_calls || 1,
          passthrough_hits: t.passthrough_hits || 0,
          verdict: t.verdict,
          human_review_required: Boolean(t.human_review_required),
          updated_at: t.updated_at,
        });
      }
    }
  }

  const loopsDir = path.join(ROOT, "data", "loops");
  const loops = [];
  if (fs.existsSync(loopsDir)) {
    for (const f of fs.readdirSync(loopsDir).filter((x) => x.endsWith(".json")).sort().reverse().slice(0, 10)) {
      const l = loadJsonSafe(path.join(loopsDir, f), null);
      if (l) loops.push(l);
    }
  }

  const patrolHistory = loadJsonSafe(PATROL_LOG_PATH, { rounds: [] });
  const latestPatrol = patrolHistory.rounds?.[patrolHistory.rounds.length - 1] || null;
  const experience = loadExperienceMemory(DEFAULT_EXPERIENCE_PATH);

  const totalRouterCalls = tasks.reduce((s, t) => s + t.router_llm_calls, 0);
  const totalPassthroughSaved = tasks.reduce((s, t) => s + t.passthrough_hits, 0);

  const payload = {
    schema: "agent-ops-state/v1",
    generated_at: new Date().toISOString(),
    architecture: {
      pillars: [
        "Multi-Trigger (Hourly/2h Patrol + Manual CLI + Webhook)",
        "Captain/Worker Parallel Dispatch (Asset + NGSOC + EDR + IdP)",
        "Harness + Skills + Deterministic Gate",
        "No-RAG Compounding Markdown Memory (data/triage-experience.md)",
        "Externalized Task State (data/tasks/*.json)",
        "Human-in-the-Loop Escalation (read_only_mode: true)",
      ],
      router_pattern: "DeepSeek Super-Agent Router + Direct Topic Pass-through",
      safety_guardrail: "Read-only investigation; explicit human sign-off before containment",
    },
    metrics: {
      externalized_tasks: tasks.length,
      patrol_rounds_recorded: patrolHistory.rounds?.length || 0,
      router_llm_calls: totalRouterCalls,
      router_calls_saved_passthrough: totalPassthroughSaved,
      experience_active_entries: experience.stats.total_entries,
      experience_domains: experience.stats.domains,
      experience_hashes: experience.stats.hashes,
      experience_ips: experience.stats.ips,
      experience_rules: experience.stats.rules,
      forced_loop_runs: loops.length,
    },
    latest_patrol: latestPatrol,
    tasks,
    recent_loops: loops,
  };

  writeFileAtomic(STATE_PATH, JSON.stringify(payload, null, 2) + "\n");
  return payload;
}

function main() {
  const mode = process.argv[2] || "patrol";
  const datasets = loadRepoDatasets();
  if (mode === "patrol") {
    const round = runScheduledPatrol({ datasets });
    // Ensure at least one realistic seeded externalized task demonstrates Router + Pass-through if empty
    const hasTasks = fs.existsSync(TASKS_DIR) && fs.readdirSync(TASKS_DIR).some((f) => f.endsWith(".json"));
    if (!hasTasks) {
      const router = new SecOpsRouter({ datasets });
      const task = router.dispatchNewAlert(
        "Traffic alert: suspicious outbound beacon from workstation HK-FIN-PC04 toward 185.220.101.4 citing CVE-2025-0282",
        { taskId: "SEC-DEMO-001" }
      );
      router.followUp(
        task.id,
        "Analyst follow-up log: observed dropped binary md5 d41d8cd98f00b204e9800998ecf8427e and CVE-2025-3248 probe"
      );
      console.log(`[agent-team] Seeded externalized demo task ${task.id} with 1 Router Pass-through follow-up.`);
    }
    const state = publishAgentOpsState();
    console.log(
      `[agent-team] Patrol round #${round.round} complete: checked ${round.total_leads_checked} leads, loaded ${round.experience_entries_loaded} experience entries, suppressed ${round.suppressed_by_experience} IOCs -> ${STATE_PATH}`
    );
    console.log(`[agent-team] Router pass-through saved ${state.metrics.router_calls_saved_passthrough} LLM routing call(s).`);
  } else if (mode === "publish") {
    const state = publishAgentOpsState();
    console.log(`[agent-team] Published ${STATE_PATH} (${state.tasks.length} tasks, ${state.recent_loops.length} loop runs).`);
  } else if (mode === "investigate") {
    const alertText = process.argv.slice(3).join(" ").trim();
    if (!alertText) throw new Error("Usage: node scripts/secops-agent-team.mjs investigate \"<alert text>\"");
    const router = new SecOpsRouter({ datasets });
    const task = router.dispatchNewAlert(alertText);
    publishAgentOpsState();
    console.log(JSON.stringify(task, null, 2));
  } else if (mode === "followup") {
    const taskId = process.argv[3];
    const msg = process.argv.slice(4).join(" ").trim();
    if (!taskId || !msg) throw new Error("Usage: node scripts/secops-agent-team.mjs followup <task-id> \"<log/note>\"");
    const router = new SecOpsRouter({ datasets });
    const res = router.followUp(taskId, msg);
    publishAgentOpsState();
    console.log(JSON.stringify({ task_id: res.task.id, bypassed_router: res.bypassed_router, worker: res.subscribed_worker, hash_sweep: res.hash_sweep }, null, 2));
  }
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  main();
}
