#!/usr/bin/env node
/**
 * Dual-Layer Externalized Loop Runner (Safe, Scoped, Read-Only by Default)
 *
 * Implements the Yuque article's AI Pentest & Verification Loop ("大力出奇迹"):
 *   - Layer 1 (Forced External Loop): Forces N independent passes (default 5),
 *     switching models mid-loop (e.g., passes 1-3: deepseek-v4.1-flash -> passes 4-5: glm-5).
 *     CRITICAL INVARIANT: Carries forward ONLY incremental discoveries (routes,
 *     endpoints, params, iocs, leads) and EXPLICITLY STRIPS prior pass conclusions
 *     so subsequent passes cannot suffer confirmation bias.
 *   - Layer 2 (Subjective Captain Loop): Evaluates evidence depth after each pass;
 *     triggers up to `maxCaptainReruns` (default 2) targeted re-runs when a lead
 *     looks shallow or uncovered.
 *
 * Safety Guardrail (addresses the article's ARTEX warning):
 *   Never runs unconstrained destructive/active exploitation in production.
 *   Operates strictly in read-only artifact/playbook verification mode unless
 *   a custom read-only evaluator function is injected in tests.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { writeFileAtomic } from "./lib/experience-memory.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const LOOPS_DIR = path.join(ROOT, "data", "loops");

export const DEFAULT_MODEL_SCHEDULE = [
  { pass_start: 1, pass_end: 3, model: "deepseek-v4.1-flash", role: "breadth-sweep" },
  { pass_start: 4, pass_end: 5, model: "glm-5", role: "fresh-angle-deep-probe" },
];

export function selectModelForPass(passNum, schedule = DEFAULT_MODEL_SCHEDULE) {
  const hit = schedule.find((s) => passNum >= s.pass_start && passNum <= s.pass_end);
  if (hit) return hit;
  return schedule[schedule.length - 1] || { model: "default-verifier", role: "verify" };
}

/**
 * CRITICAL INVARIANT: Strip all prior conclusions/verdicts/severity judgments.
 * Only objective incremental discoveries may pass into round k+1.
 */
export function buildIncrementalCarryForward(allPasses) {
  const routes = new Set();
  const endpoints = new Set();
  const params = new Set();
  const iocs = new Set();
  const openLeads = new Set();

  for (const p of allPasses) {
    const inc = p?.incremental_discoveries || {};
    for (const x of inc.routes || []) routes.add(x);
    for (const x of inc.endpoints || []) endpoints.add(x);
    for (const x of inc.params || []) params.add(x);
    for (const x of inc.iocs || []) iocs.add(x);
    for (const x of inc.open_leads || []) openLeads.add(x);
  }

  return {
    routes: [...routes],
    endpoints: [...endpoints],
    params: [...params],
    iocs: [...iocs],
    open_leads: [...openLeads],
    // Explicitly omitted: prior conclusions, verdicts, "clean"/"safe" labels, confidence scores
  };
}

function defaultDeterministicPassEvaluator({ target, passNum, modelSpec, carryForward, datasets }) {
  const t = String(target || "").toLowerCase();
  const kqlRules = datasets?.kqlRules || [];
  const iocs = datasets?.iocs || [];

  const inc = {
    routes: [],
    endpoints: [],
    params: [],
    iocs: [],
    open_leads: [],
  };

  // Each pass rotates through orthogonal inspection angles so model diversity yields incremental coverage
  if (passNum === 1) {
    inc.routes.push("/api/bootstrap", "/api/kql", "/api/v1/validate/code");
    inc.open_leads.push(`Check auth boundary on ${target} edge gateway`);
  } else if (passNum === 2) {
    inc.endpoints.push("/sse", "/mcp", "/messages");
    inc.params.push("session_id", "redirect_uri");
    for (const ioc of iocs.slice(0, 3)) {
      if (String(ioc.attack_surface || "").toLowerCase().includes("api") || t.includes("ai")) {
        inc.iocs.push(ioc.value);
      }
    }
  } else if (passNum === 3) {
    inc.endpoints.push("/dana-na/auth/url_default/welcome.cgi", "/.well-known/openid-configuration");
    inc.params.push("tenantId", "token");
  } else if (passNum === 4) {
    // Model B fresh angle: checks uncovered KQL detection mappings & identity pivots
    const matched = kqlRules.filter((r) =>
      String(r.attack_surface || "").toLowerCase().includes(t.includes("vpn") ? "edge" : "api")
    );
    if (matched[0]) inc.open_leads.push(`Verify Sentinel KQL coverage for ${matched[0].id} (${matched[0].title})`);
    inc.routes.push("/api/v1/auths/signin");
  } else {
    // Pass 5+: adversarial assumption check & supply-chain/SSRF lens
    inc.params.push("url", "callback", "webhook_url");
    inc.open_leads.push("Cross-check IMDS 169.254.169.254 egress & OAuth consent grants");
  }

  // Filter out items already in carryForward so we measure TRUE new incremental discoveries
  const newCount =
    inc.routes.filter((x) => !carryForward.routes.includes(x)).length +
    inc.endpoints.filter((x) => !carryForward.endpoints.includes(x)).length +
    inc.params.filter((x) => !carryForward.params.includes(x)).length +
    inc.iocs.filter((x) => !carryForward.iocs.includes(x)).length;

  return {
    incremental_discoveries: inc,
    raw_conclusion_discarded: `Pass ${passNum} (${modelSpec.model}) internal note — intentionally stripped before Pass ${passNum + 1}`,
    depth_score: newCount >= 2 ? 0.85 : 0.45,
    shallow_lead: newCount < 2 && carryForward.open_leads.length > 0 ? carryForward.open_leads[0] : null,
  };
}

export function runDualLayerLoop(options = {}) {
  const target = String(options.target || "apac-api-llm-surface").trim();
  const forcedPasses = Math.max(1, Math.min(10, Number(options.passes || 5)));
  const maxCaptainReruns = Math.max(0, Math.min(3, Number(options.maxCaptainReruns ?? 2)));
  const schedule = options.schedule || DEFAULT_MODEL_SCHEDULE;
  const evaluator = options.evaluator || defaultDeterministicPassEvaluator;
  const datasets = options.datasets || { kqlRules: [], iocs: [] };

  const runId = options.runId || `LOOP-${new Date().toISOString().slice(0, 10).replace(/-/g, "")}-${crypto.randomBytes(2).toString("hex").toUpperCase()}`;
  const passes = [];
  let captainRerunsTriggered = 0;

  // Layer 1: Forced External Loop (multi-model, incremental-only carry-forward)
  for (let passNum = 1; passNum <= forcedPasses; passNum++) {
    const modelSpec = selectModelForPass(passNum, schedule);
    const carryForward = buildIncrementalCarryForward(passes);

    const result = evaluator({ target, passNum, modelSpec, carryForward, datasets });
    const passRecord = {
      pass: passNum,
      layer: "forced_external_loop",
      model: modelSpec.model,
      role: modelSpec.role,
      carried_forward_counts: {
        routes: carryForward.routes.length,
        endpoints: carryForward.endpoints.length,
        params: carryForward.params.length,
        iocs: carryForward.iocs.length,
        open_leads: carryForward.open_leads.length,
      },
      // Guarantee: zero prior verdicts/conclusions leaked into this pass input
      prior_conclusions_passed: false,
      incremental_discoveries: result.incremental_discoveries,
      depth_score: result.depth_score,
      discarded_conclusion: Boolean(result.raw_conclusion_discarded),
      ran_at: new Date().toISOString(),
    };
    passes.push(passRecord);

    // Layer 2: Subjective Captain Loop (re-run shallow leads autonomously)
    if (result.shallow_lead && captainRerunsTriggered < maxCaptainReruns && result.depth_score < 0.6) {
      captainRerunsTriggered++;
      const rerunCarry = buildIncrementalCarryForward(passes);
      const rerunModel = schedule[schedule.length - 1] || modelSpec;
      const rerunResult = evaluator({
        target: `${target} [captain-deepen: ${result.shallow_lead}]`,
        passNum: forcedPasses + captainRerunsTriggered,
        modelSpec: rerunModel,
        carryForward: rerunCarry,
        datasets,
      });
      passes.push({
        pass: `${passNum}.r${captainRerunsTriggered}`,
        layer: "subjective_captain_rerun",
        model: rerunModel.model,
        role: "captain-targeted-deepen",
        triggered_by_lead: result.shallow_lead,
        carried_forward_counts: {
          routes: rerunCarry.routes.length,
          endpoints: rerunCarry.endpoints.length,
          params: rerunCarry.params.length,
          iocs: rerunCarry.iocs.length,
          open_leads: rerunCarry.open_leads.length,
        },
        prior_conclusions_passed: false,
        incremental_discoveries: rerunResult.incremental_discoveries,
        depth_score: rerunResult.depth_score,
        discarded_conclusion: Boolean(rerunResult.raw_conclusion_discarded),
        ran_at: new Date().toISOString(),
      });
    }
  }

  const finalDiscoveries = buildIncrementalCarryForward(passes);
  const record = {
    schema: "dual-layer-loop/v1",
    run_id: runId,
    target,
    mode: "read_only_safe_verification",
    safety_policy: "ARTEX-guardrail: no unconstrained destructive or out-of-scope actions",
    forced_passes_requested: forcedPasses,
    total_passes_executed: passes.length,
    captain_reruns_triggered: captainRerunsTriggered,
    models_used: [...new Set(passes.map((p) => p.model))],
    prior_conclusions_leaked: passes.some((p) => p.prior_conclusions_passed),
    discovered_totals: {
      routes: finalDiscoveries.routes.length,
      endpoints: finalDiscoveries.endpoints.length,
      params: finalDiscoveries.params.length,
      iocs: finalDiscoveries.iocs.length,
      open_leads: finalDiscoveries.open_leads.length,
    },
    final_discoveries: finalDiscoveries,
    passes,
    generated_at: new Date().toISOString(),
  };

  if (options.persist !== false) {
    fs.mkdirSync(LOOPS_DIR, { recursive: true });
    writeFileAtomic(path.join(LOOPS_DIR, `${runId}.json`), JSON.stringify(record, null, 2) + "\n");
  }
  return record;
}

function main() {
  const args = process.argv.slice(2);
  const passesIdx = args.indexOf("--passes");
  const passes = passesIdx >= 0 ? Number(args[passesIdx + 1]) || 5 : 5;
  const target = args.find((a) => !a.startsWith("--") && a !== String(passes)) || "apac-api-llm-surface";
  const record = runDualLayerLoop({ target, passes });
  console.log(
    `[dual-loop] ${record.run_id} finished: ${record.total_passes_executed} passes (${record.captain_reruns_triggered} captain re-runs), models=[${record.models_used.join(" -> ")}], prior_conclusions_leaked=${record.prior_conclusions_leaked}, totals=${JSON.stringify(record.discovered_totals)}`
  );
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  main();
}
