/**
 * Compounding Markdown Experience Memory (No-RAG Operational Memory)
 *
 * Inspired by the "聊聊我们在探索的 AI For Security" article:
 *   Instead of paying embedding/RAG token costs on every alert patrol, store
 *   verified false positives, normal business baselines, and rule-hardening
 *   exclusions in a plain, human-editable Markdown file (`data/triage-experience.md`).
 *   Patrol agents read it BEFORE escalating leads, and periodic compaction keeps
 *   it tight while feeding deterministic exclusion diffs into KQL rules.
 */
import fs from "node:fs";
import path from "node:path";

export const DEFAULT_EXPERIENCE_PATH = path.resolve("data/triage-experience.md");

export const SECTION_TITLES = {
  domains: "Suppressed False-Positive Domains",
  hashes: "Suppressed False-Positive Hashes",
  ips: "Suppressed False-Positive IPs",
  rules: "Known Noisy KQL Rules & Business Exclusions",
  log: "Compaction & Hygiene Log",
};

export function writeFileAtomic(filePath, content) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const tmp = `${filePath}.tmp`;
  fs.writeFileSync(tmp, content, "utf8");
  fs.renameSync(tmp, filePath);
}

function parseMetaFields(tail) {
  const fields = {};
  for (const part of tail.split("|")) {
    const trimmed = part.trim();
    const idx = trimmed.indexOf(":");
    if (idx <= 0) continue;
    const key = trimmed.slice(0, idx).trim().toLowerCase();
    const val = trimmed.slice(idx + 1).trim();
    if (key) fields[key] = val;
  }
  return fields;
}

function extractEntryFields(line) {
  const m = line.match(/^\s*-\s*`([^`]+)`(?:\s*\|\s*(.*))?$/);
  if (!m) return null;
  const value = m[1].trim();
  const tail = m[2] || "";
  if (!value) return null;
  return { value, fields: parseMetaFields(tail), rawTail: tail.trim() };
}

function normalizeSectionKey(heading) {
  const h = heading.toLowerCase();
  if (h.includes("domain")) return "domains";
  if (h.includes("hash")) return "hashes";
  if (h.includes("ip")) return "ips";
  if (h.includes("kql") || h.includes("rule")) return "rules";
  if (h.includes("compaction") || h.includes("hygiene") || h.includes("log")) return "log";
  return null;
}

export function isValidDomain(domain) {
  const d = String(domain || "").trim().toLowerCase();
  return /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/.test(d);
}

export function isValidHash(hash) {
  const h = String(hash || "").trim().toLowerCase();
  return /^[a-f0-9]{32}$/.test(h) || /^[a-f0-9]{40}$/.test(h) || /^[a-f0-9]{64}$/.test(h);
}

export function isValidIp(ip) {
  const parts = String(ip || "").trim().split(".");
  if (parts.length !== 4) return false;
  return parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) >= 0 && Number(p) <= 255);
}

export function parseExperienceMarkdown(markdown, options = {}) {
  const today = options.today || new Date().toISOString().slice(0, 10);
  const domains = [];
  const hashes = [];
  const ips = [];
  const rules = [];
  const log = [];
  const errors = [];
  const expired = [];

  const seenDomains = new Set();
  const seenHashes = new Set();
  const seenIps = new Set();
  const seenRules = new Set();

  let activeSection = null;
  const lines = String(markdown || "").split(/\r?\n/);

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const headingMatch = line.match(/^##\s+(.+)$/);
    if (headingMatch) {
      activeSection = normalizeSectionKey(headingMatch[1]);
      continue;
    }
    if (!activeSection || !line.trim().startsWith("-")) continue;

    if (activeSection === "log") {
      const logMatch = line.match(/^\s*-\s*`([^`]+)`\s*\|\s*(.+)$/);
      if (logMatch) log.push({ date: logMatch[1].trim(), note: logMatch[2].trim() });
      continue;
    }

    const parsed = extractEntryFields(line);
    if (!parsed) {
      errors.push(`Line ${i + 1}: malformed entry in section "${activeSection}"`);
      continue;
    }

    const { value, fields } = parsed;
    const isExpired = Boolean(fields.expires && /^\d{4}-\d{2}-\d{2}$/.test(fields.expires) && fields.expires < today);
    if (isExpired) {
      expired.push({ section: activeSection, value, expires: fields.expires });
      continue;
    }

    if (activeSection === "domains") {
      const v = value.toLowerCase();
      if (!isValidDomain(v)) {
        errors.push(`Line ${i + 1}: invalid domain "${value}"`);
        continue;
      }
      if (seenDomains.has(v)) continue;
      seenDomains.add(v);
      domains.push({
        value: v,
        reason: fields.reason || "Analyst/patrol verified false positive",
        added: fields.added || today,
        source: fields.source || "analyst",
        ...(fields.expires ? { expires: fields.expires } : {}),
      });
    } else if (activeSection === "hashes") {
      const v = value.toLowerCase();
      if (!isValidHash(v)) {
        errors.push(`Line ${i + 1}: invalid hash "${value}"`);
        continue;
      }
      if (seenHashes.has(v)) continue;
      seenHashes.add(v);
      hashes.push({
        value: v,
        reason: fields.reason || "Known benign/empty file hash",
        added: fields.added || today,
        source: fields.source || "analyst",
        ...(fields.expires ? { expires: fields.expires } : {}),
      });
    } else if (activeSection === "ips") {
      const v = value.trim();
      if (!isValidIp(v)) {
        errors.push(`Line ${i + 1}: invalid IPv4 "${value}"`);
        continue;
      }
      if (seenIps.has(v)) continue;
      seenIps.add(v);
      ips.push({
        value: v,
        reason: fields.reason || "Known benign IP",
        added: fields.added || today,
        source: fields.source || "analyst",
        ...(fields.expires ? { expires: fields.expires } : {}),
      });
    } else if (activeSection === "rules") {
      const key = value.toLowerCase();
      if (seenRules.has(key)) continue;
      seenRules.add(key);
      // Extract exclusion_kql safely even if it starts with a KQL pipe `|`
      const exclMatch = line.match(/exclusion_kql:\s*(.*?)(?:\s*\|\s*added:|$)/i);
      const exclusionKql = exclMatch ? exclMatch[1].trim() : fields.exclusion_kql || "";
      rules.push({
        pattern: value,
        surface: fields.surface || "All Surfaces",
        benign_context: fields.benign_context || "Verified benign enterprise workflow",
        exclusion_kql: exclusionKql,
        added: fields.added || today,
        ...(fields.expires ? { expires: fields.expires } : {}),
      });
    }
  }

  return {
    domains,
    hashes,
    ips,
    rules,
    log,
    expired,
    errors,
    sets: {
      domains: seenDomains,
      hashes: seenHashes,
      ips: seenIps,
    },
    stats: {
      total_entries: domains.length + hashes.length + ips.length + rules.length,
      domains: domains.length,
      hashes: hashes.length,
      ips: ips.length,
      rules: rules.length,
      expired_pruned: expired.length,
      parse_errors: errors.length,
    },
  };
}

export function loadExperienceMemory(filePath = DEFAULT_EXPERIENCE_PATH, options = {}) {
  if (!fs.existsSync(filePath)) {
    return parseExperienceMarkdown("", options);
  }
  const md = fs.readFileSync(filePath, "utf8");
  return parseExperienceMarkdown(md, options);
}

export function formatExperienceMarkdown(parsed, compactionNote) {
  const lines = [
    "# APAC Cyber Intel — Compounding Triage Experience Memory",
    "",
    "> **No-RAG operational memory:** Human-curated and patrol-appended false positives, normal business baselines, and rule-hardening exclusions stored as plain versioned Markdown. Patrol runs read this file *before* escalating leads, keeping alert noise and LLM token spend dropping across every cycle. Run `npm run ops:compact` to deduplicate, prune expired entries, and regenerate `public/rule-hardening-proposals.json`.",
    "",
    `## ${SECTION_TITLES.domains}`,
    "",
    "<!-- Format: - `domain` | reason: ... | added: YYYY-MM-DD | source: patrol|analyst|seed -->",
    ...parsed.domains.map(
      (d) =>
        `- \`${d.value}\` | reason: ${d.reason} | added: ${d.added}${d.expires ? ` | expires: ${d.expires}` : ""} | source: ${d.source}`
    ),
    "",
    `## ${SECTION_TITLES.hashes}`,
    "",
    "<!-- Format: - `hash` | reason: ... | added: YYYY-MM-DD | source: patrol|analyst|seed -->",
    ...parsed.hashes.map(
      (h) =>
        `- \`${h.value}\` | reason: ${h.reason} | added: ${h.added}${h.expires ? ` | expires: ${h.expires}` : ""} | source: ${h.source}`
    ),
    "",
    `## ${SECTION_TITLES.ips}`,
    "",
    "<!-- Format: - `ip` | reason: ... | added: YYYY-MM-DD | expires: YYYY-MM-DD | source: patrol|analyst|seed -->",
    ...parsed.ips.map(
      (ip) =>
        `- \`${ip.value}\` | reason: ${ip.reason} | added: ${ip.added}${ip.expires ? ` | expires: ${ip.expires}` : ""} | source: ${ip.source}`
    ),
    "",
    `## ${SECTION_TITLES.rules}`,
    "",
    "<!-- Format: - `rule_or_pattern` | surface: ... | benign_context: ... | exclusion_kql: ... | added: YYYY-MM-DD -->",
    ...parsed.rules.map(
      (r) =>
        `- \`${r.pattern}\` | surface: ${r.surface} | benign_context: ${r.benign_context} | exclusion_kql: ${r.exclusion_kql} | added: ${r.added}${r.expires ? ` | expires: ${r.expires}` : ""}`
    ),
    "",
    `## ${SECTION_TITLES.log}`,
    "",
    "<!-- Updated automatically by scripts/compact-experience.mjs -->",
    ...parsed.log.slice(-20).map((entry) => `- \`${entry.date}\` | ${entry.note}`),
  ];

  if (compactionNote) {
    const today = new Date().toISOString().slice(0, 10);
    lines.push(`- \`${today}\` | ${compactionNote}`);
  }
  lines.push("");
  return lines.join("\n");
}

export function compactExperienceMarkdown(markdown, options = {}) {
  const rawBulletCount = String(markdown || "")
    .split(/\r?\n/)
    .filter((l) => /^\s*-\s*`[^`]+`/.test(l) && !/\|\s*Seeded|\|\s*Compacted/i.test(l)).length;
  const parsed = parseExperienceMarkdown(markdown, options);
  const removed = Math.max(0, rawBulletCount - parsed.stats.total_entries - parsed.log.length);
  const note =
    options.note ||
    `Compacted experience memory (${parsed.stats.domains} domains, ${parsed.stats.hashes} hashes, ${parsed.stats.ips} IPs, ${parsed.stats.rules} rule exclusions; pruned ${parsed.stats.expired_pruned} expired, deduped ${removed}).`;
  const compacted = formatExperienceMarkdown(parsed, note);
  return {
    markdown: compacted,
    parsed,
    stats: {
      ...parsed.stats,
      duplicates_removed: Math.max(0, removed - parsed.stats.expired_pruned),
    },
  };
}

export function shouldSuppressIoc(ioc, experience) {
  if (!ioc || !experience?.sets) return { suppressed: false, reason: "" };
  const valLower = String(ioc.value || "").trim().toLowerCase();
  if (ioc.type === "domain" && experience.sets.domains.has(valLower)) {
    const hit = experience.domains.find((d) => d.value === valLower);
    return { suppressed: true, reason: `experience.md domain: ${hit?.reason || valLower}` };
  }
  if (ioc.type === "hash" && experience.sets.hashes.has(valLower)) {
    const hit = experience.hashes.find((h) => h.value === valLower);
    return { suppressed: true, reason: `experience.md hash: ${hit?.reason || valLower}` };
  }
  if ((ioc.type === "ipv4" || ioc.type === "ipv6") && experience.sets.ips.has(valLower)) {
    const hit = experience.ips.find((ip) => ip.value === valLower);
    return { suppressed: true, reason: `experience.md ip: ${hit?.reason || valLower}` };
  }
  return { suppressed: false, reason: "" };
}

export function appendExperienceEntry(filePath, section, entry) {
  const existingMd = fs.existsSync(filePath) ? fs.readFileSync(filePath, "utf8") : "";
  const parsed = parseExperienceMarkdown(existingMd);
  const today = new Date().toISOString().slice(0, 10);

  if (section === "domains") {
    const v = String(entry.value || "").trim().toLowerCase();
    if (!isValidDomain(v)) throw new Error(`Invalid domain: ${entry.value}`);
    if (parsed.sets.domains.has(v)) return { added: false, parsed };
    parsed.domains.push({ value: v, reason: entry.reason || "Verified FP", added: today, source: entry.source || "patrol" });
  } else if (section === "hashes") {
    const v = String(entry.value || "").trim().toLowerCase();
    if (!isValidHash(v)) throw new Error(`Invalid hash: ${entry.value}`);
    if (parsed.sets.hashes.has(v)) return { added: false, parsed };
    parsed.hashes.push({ value: v, reason: entry.reason || "Verified benign hash", added: today, source: entry.source || "patrol" });
  } else if (section === "ips") {
    const v = String(entry.value || "").trim();
    if (!isValidIp(v)) throw new Error(`Invalid IPv4: ${entry.value}`);
    if (parsed.sets.ips.has(v)) return { added: false, parsed };
    parsed.ips.push({ value: v, reason: entry.reason || "Verified benign IP", added: today, source: entry.source || "patrol", ...(entry.expires ? { expires: entry.expires } : {}) });
  } else if (section === "rules") {
    const pattern = String(entry.pattern || entry.value || "").trim();
    if (!pattern) throw new Error("Rule pattern required");
    if (parsed.rules.some((r) => r.pattern.toLowerCase() === pattern.toLowerCase())) return { added: false, parsed };
    parsed.rules.push({
      pattern,
      surface: entry.surface || "All Surfaces",
      benign_context: entry.benign_context || "Verified benign workflow",
      exclusion_kql: entry.exclusion_kql || "",
      added: today,
    });
  } else {
    throw new Error(`Unknown experience section: ${section}`);
  }

  const nextMd = formatExperienceMarkdown(parsed, null);
  writeFileAtomic(filePath, nextMd);
  return { added: true, parsed: parseExperienceMarkdown(nextMd) };
}
