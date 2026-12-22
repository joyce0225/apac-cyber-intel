#!/usr/bin/env node
/**
 * Compounding Experience Compactor & Rule-Hardening Flywheel
 *
 * Implements the Yuque article's compounding SecOps loop:
 *   1. Reads `data/triage-experience.md` (no RAG, plain Markdown memory)
 *   2. Optionally compacts/deduplicates/prunes expired entries (`--write`)
 *   3. Matches known noisy patterns against `public/kql-stream.json`
 *   4. Emits `public/rule-hardening-proposals.json` containing deterministic
 *      Sentinel KQL exclusion diffs ready for human PR review & Kusto replay.
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  DEFAULT_EXPERIENCE_PATH,
  compactExperienceMarkdown,
  loadExperienceMemory,
  writeFileAtomic,
} from "./lib/experience-memory.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const PUBLIC_DIR = path.join(ROOT, "public");

export function buildRuleHardeningProposals(experience, kqlRules = []) {
  const proposals = [];

  for (const ruleExp of experience.rules || []) {
    const patLower = ruleExp.pattern.toLowerCase();
    const matched = kqlRules.filter((r) => {
      const hay = `${r.id || ""} ${r.title || ""} ${r.description || ""} ${r.kql || ""}`.toLowerCase();
      return hay.includes(patLower);
    });

    const sampleRules = matched.slice(0, 5).map((r) => ({
      id: r.id,
      title: r.title,
      attack_surface: r.attack_surface || "Unknown",
      severity: r.severity || "Medium",
    }));

    const firstKql = matched[0]?.kql || "";
    const exclusionLine = ruleExp.exclusion_kql || `// TODO: Exclude benign context: ${ruleExp.benign_context}`;
    const alreadyExcluded = firstKql
      ? firstKql.toLowerCase().includes(exclusionLine.toLowerCase().replace(/^\|\s*/, "").slice(0, 28))
      : false;

    const proposedSnippet = firstKql
      ? insertExclusionIntoKql(firstKql, exclusionLine)
      : exclusionLine;

    proposals.push({
      id: `rhp-${ruleExp.pattern.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "")}`,
      pattern: ruleExp.pattern,
      surface: ruleExp.surface,
      benign_context: ruleExp.benign_context,
      exclusion_kql: exclusionLine,
      matched_rule_count: matched.length,
      already_tuned_sample: alreadyExcluded,
      sample_rules: sampleRules,
      proposed_kql_diff: proposedSnippet,
      replay_command: "npm run test:kusto",
      review_status: "pending_human_review",
      added: ruleExp.added,
    });
  }

  return {
    schema: "rule-hardening-proposals/v1",
    generated_at: new Date().toISOString(),
    experience_source: "data/triage-experience.md",
    experience_stats: experience.stats,
    total_kql_rules_scanned: kqlRules.length,
    total_proposals: proposals.length,
    total_rules_impacted: proposals.reduce((sum, p) => sum + p.matched_rule_count, 0),
    proposals,
  };
}

function insertExclusionIntoKql(kql, exclusionLine) {
  const lines = String(kql).split(/\r?\n/);
  const cleanExcl = exclusionLine.trim().startsWith("|") ? exclusionLine.trim() : `| ${exclusionLine.trim()}`;
  const projIdx = lines.findIndex((l) => /^\s*\|\s*(project|summarize|sort|order|take|limit|extend)\b/i.test(l));
  if (projIdx > 0) {
    lines.splice(projIdx, 0, cleanExcl);
  } else {
    lines.push(cleanExcl);
  }
  return lines.join("\n");
}

function main() {
  const shouldWrite = process.argv.includes("--write");
  const expPath = path.join(ROOT, "data", "triage-experience.md");
  let experience;

  if (shouldWrite && fs.existsSync(expPath)) {
    const raw = fs.readFileSync(expPath, "utf8");
    const result = compactExperienceMarkdown(raw);
    writeFileAtomic(expPath, result.markdown);
    experience = result.parsed;
    console.log(
      `[experience] Compacted ${expPath}: ${result.stats.total_entries} active entries (pruned ${result.stats.expired_pruned}, deduped ${result.stats.duplicates_removed})`
    );
  } else {
    experience = loadExperienceMemory(fs.existsSync(expPath) ? expPath : DEFAULT_EXPERIENCE_PATH);
  }

  let kqlRules = [];
  const kqlPath = path.join(PUBLIC_DIR, "kql-stream.json");
  if (fs.existsSync(kqlPath)) {
    try {
      const kqlJson = JSON.parse(fs.readFileSync(kqlPath, "utf8"));
      kqlRules = Array.isArray(kqlJson?.detections) ? kqlJson.detections : [];
    } catch (err) {
      console.warn(`[experience] Warning: failed to read kql-stream.json: ${err.message}`);
    }
  }

  const proposals = buildRuleHardeningProposals(experience, kqlRules);
  const outPath = path.join(PUBLIC_DIR, "rule-hardening-proposals.json");
  writeFileAtomic(outPath, JSON.stringify(proposals, null, 2) + "\n");
  console.log(
    `[experience] Wrote ${outPath}: ${proposals.total_proposals} rule-hardening proposals scanning ${kqlRules.length} KQL rules (${proposals.total_rules_impacted} rule matches).`
  );
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  main();
}
