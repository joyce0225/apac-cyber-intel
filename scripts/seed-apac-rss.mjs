/**
 * APAC RSS & Ransomware Seed Worker
 * Polls localized APAC Google News RSS, official APAC CERTs (HKCERT, JPCERT/CC, ACSC, iThome TW),
 * and Ransomware.live (filtered to APAC countries).
 * - Writes `public/bootstrap.json` for free GitHub Pages hosting (synced up to today).
 * - Optionally publishes to Upstash Redis when UPSTASH_REDIS_REST_URL is set.
 */
import fs from "node:fs";
import path from "node:path";
import { Redis } from "@upstash/redis";

const LOOKBACK_DAYS = 30;
const APAC_COUNTRIES = new Set(["HK", "SG", "JP", "KR", "TW", "AU", "CN", "MY", "TH", "ID", "VN", "PH", "IN", "NZ"]);

const gnews = (q, hl, gl, ceid) =>
  `https://news.google.com/rss/search?q=${encodeURIComponent(`${q} when:${LOOKBACK_DAYS}d`)}&hl=${hl}&gl=${gl}&ceid=${ceid}`;

const FEEDS = [
  { region: "HK", lang: "zh-HK", name: "Google News HK (ZH)", url: gnews("黑客 OR 勒索軟件 OR 資料外洩 OR 網絡攻擊 OR 私隱公署", "zh-HK", "HK", "HK:zh-Hant") },
  { region: "HK", lang: "en-HK", name: "Google News HK (EN)", url: gnews("Hong Kong cyberattack OR ransomware OR data breach OR PCPD", "en-HK", "HK", "HK:en") },
  { region: "HK", lang: "en-HK", name: "HKCERT Bulletins", url: "https://www.hkcert.org/getrss/security-bulletin" },
  { region: "SG", lang: "en-SG", name: "Google News SG (EN)", url: gnews("Singapore cyberattack OR ransomware OR data breach OR PDPC", "en-SG", "SG", "SG:en") },
  { region: "TW", lang: "zh-TW", name: "Google News TW (ZH)", url: gnews("駭客 OR 勒索軟體 OR 個資外洩 OR 資安事件", "zh-TW", "TW", "TW:zh-Hant") },
  { region: "TW", lang: "zh-TW", name: "iThome Taiwan", url: "https://www.ithome.com.tw/rss" },
  { region: "JP", lang: "ja", name: "Google News JP (JA)", url: gnews("サイバー攻撃 OR ランサムウェア OR 情報漏洩", "ja", "JP", "JP:ja") },
  { region: "JP", lang: "en", name: "JPCERT/CC (EN)", url: "https://www.jpcert.or.jp/english/rss/jpcert-en.rdf" },
  { region: "KR", lang: "ko", name: "Google News KR (KO)", url: gnews("해킹 OR 랜섬웨어 OR 개인정보 유출 OR 사이버 공격", "ko", "KR", "KR:ko") },
  { region: "AU", lang: "en-AU", name: "Google News AU (EN)", url: gnews("Australia cyberattack OR ransomware OR data breach OR ACSC", "en-AU", "AU", "AU:en") },
  { region: "AU", lang: "en-AU", name: "ACSC Alerts", url: "https://www.cyber.gov.au/rss/alerts" },
];

function decodeEntities(str) {
  return String(str || "")
    .replace(/&amp;/g, "&")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&nbsp;/gi, " ")
    .replace(/&#(\d+);/g, (_, n) => String.fromCharCode(Number(n)));
}

function stripHtml(raw) {
  return decodeEntities(raw)
    .replace(/<[^>]+>/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

function classifyAttack(text) {
  const t = text.toLowerCase();
  if (/ransomware|勒索|ランサムウェア|랜섬웨어|extortion/.test(t)) return "Ransomware / Extortion";
  if (/deepfake|深偽|ai.?scam|ai.?fraud|voice clon/.test(t)) return "AI-Assisted / Deepfake Fraud";
  if (/phish|釣魚|피싱|フィッシング|bec/.test(t)) return "Phishing / BEC";
  if (/ddos|denial of service|阻斷服務/.test(t)) return "DDoS";
  if (/supply chain|供應鏈|サプライチェーン/.test(t)) return "Supply Chain";
  if (/zero.?day|cve-|vulnerability|漏洞|脆弱性|취약점/.test(t)) return "Vulnerability Exploitation";
  if (/breach|leak|外洩|漏洩|유출|hacked|入侵|駭客|黑客/.test(t)) return "Data Breach / Exfiltration";
  return "Cyber Incident";
}

function classifySeverity(attackType) {
  if (attackType === "Ransomware / Extortion" || attackType === "Supply Chain") return "Critical";
  if (attackType === "Data Breach / Exfiltration" || attackType === "Vulnerability Exploitation" || attackType === "AI-Assisted / Deepfake Fraud") return "High";
  return "Medium";
}

function classifyAttackSurface(text, tables = [], attackType = "") {
  const t = String(text || "").toLowerCase();
  const tblSet = new Set((tables || []).map((x) => String(x)));

  if (
    tblSet.has("AWSCloudTrail") ||
    tblSet.has("AzureDiagnostics") ||
    tblSet.has("AzureActivity") ||
    /\b(aws|cloudtrail|azure|key vault|gcp|kubernetes|k8s|docker|container|iam|s3|kudu|app service|terraform|cloud control|ssrf)\b/.test(t)
  ) {
    return "Cloud Control Plane";
  }
  if (
    tblSet.has("SigninLogs") ||
    tblSet.has("AuditLogs") ||
    tblSet.has("AADServicePrincipalSignInLogs") ||
    tblSet.has("AADNonInteractiveUserSignInLogs") ||
    tblSet.has("AADManagedIdentitySignInLogs") ||
    tblSet.has("IdentityDirectoryEvents") ||
    tblSet.has("IdentityLogonEvents") ||
    tblSet.has("IdentityQueryEvents") ||
    /\b(entra|oauth|aitm|device code|kerberoast|dcsync|signin|okta|sso|mfa|credential|lsass|identity|pass-the-hash|token theft|account takeover|active directory|brute force)\b/.test(t)
  ) {
    return "Account Takeover / Identity";
  }
  if (
    tblSet.has("EmailEvents") ||
    tblSet.has("OfficeActivity") ||
    tblSet.has("UrlClickEvents") ||
    /phish|釣魚|피싱|フィッシング|\bbec\b|inbox|email|exchange|outlook|sharepoint|onedrive|teams|slack|wire fraud|invoice/.test(t)
  ) {
    return "Email / Collaboration";
  }
  if (
    attackType === "Supply Chain" ||
    /supply chain|供應鏈|サプライチェーン|\b(npm|pypi|github action|gitlab|jenkins|ci\/cd|ci-cd|teamcity|dependency|package manager)\b/.test(t)
  ) {
    return "CI/CD & Supply Chain";
  }
  if (
    tblSet.has("CommonSecurityLog") ||
    tblSet.has("W3CIISLog") ||
    tblSet.has("imWebSession") ||
    tblSet.has("_Im_WebSession") ||
    /\b(vpn|ivanti|fortinet|fortigate|pan-os|palo alto|citrix|waf|ddos|firewall|edge appliance|webshell|iis|nginx|apache|tomcat|confluence|zero.?day)\b|cve-\d{4}-/.test(t)
  ) {
    return "Edge Appliance / VPN";
  }
  if (
    attackType === "AI-Assisted / Deepfake Fraud" ||
    /\b(llm|ollama|mcp|prompt injection|openwebui|langserve|langchain|copilot|openai|anthropic|claude|gpt|vllm|huggingface|graphql|rest api|api endpoint|deepfake|voice clon|agentic|ai agent)\b/.test(t)
  ) {
    return "API / LLM Endpoint";
  }
  return "Endpoint / EDR";
}

function inferMitre(text, attackType = "", fallbackTactic = "Execution", fallbackTechnique = "T1059") {
  const raw = String(text || "");
  const t = raw.toLowerCase();
  const explicitMatch = raw.match(/\b(T1\d{3}(?:\.\d{3})?)\b/i);
  const explicitTech = explicitMatch ? explicitMatch[1].toUpperCase() : null;

  let tactic = fallbackTactic;
  let technique = fallbackTechnique;

  if (attackType === "Ransomware / Extortion" || /ransomware|勒索|ランサムウェア|랜섬웨어|extortion|shadow copy|vssadmin|encrypt/.test(t)) {
    tactic = "Impact";
    technique = "T1486";
  } else if (attackType === "DDoS" || /ddos|denial of service|阻斷服務|flood/.test(t)) {
    tactic = "Impact";
    technique = "T1498";
  } else if (attackType === "Supply Chain" || /supply chain|供應鏈|サプライチェーン|\b(npm|pypi|ci\/cd|jenkins|github action)\b/.test(t)) {
    tactic = "Initial Access";
    technique = "T1195.002";
  } else if (attackType === "Phishing / BEC" || /phish|釣魚|피싱|フィッシング|\bbec\b|inbox rule/.test(t)) {
    tactic = "Initial Access";
    technique = "T1566";
  } else if (attackType === "AI-Assisted / Deepfake Fraud" || /deepfake|深偽|voice clon|prompt injection/.test(t)) {
    tactic = "Initial Access";
    technique = "T1566";
  } else if (attackType === "Vulnerability Exploitation" || /cve-\d{4}-|zero.?day|\brce\b|exploit|webshell|漏洞|脆弱性|취약점/.test(t)) {
    tactic = "Initial Access";
    technique = "T1190";
  } else if (/lsass|kerberoast|dcsync|credential|oauth|aitm|token theft|mimikatz|sekurlsa|brute force|password/.test(t)) {
    tactic = "Credential Access";
    technique = "T1003";
  } else if (attackType === "Data Breach / Exfiltration" || /exfil|breach|leak|外洩|漏洩|유출|data theft/.test(t)) {
    tactic = "Exfiltration";
    technique = "T1041";
  } else if (/log clear|wevtutil|bypass|evasion|tamper|byovd|rootkit|amsi|etw|disable defender/.test(t)) {
    tactic = "Defense Evasion";
    technique = "T1562.001";
  } else if (/persistence|registry|scheduled task|cron|startup|autorun|service create/.test(t)) {
    tactic = "Persistence";
    technique = "T1053";
  } else if (/\bc2\b|beacon|tunnel|ngrok|cloudflared|rmm|reverse shell|dns tunnel|command and control/.test(t)) {
    tactic = "Command and Control";
    technique = "T1071";
  } else if (/recon|scan|enum|discovery|nmap|whoami|sweep|enumerate/.test(t)) {
    tactic = "Discovery";
    technique = "T1082";
  }

  return {
    mitre_tactic: tactic,
    mitre_technique: explicitTech || technique,
  };
}

const KNOWN_KQL_TABLES = [
  "SecurityEvent",
  "DeviceProcessEvents",
  "DeviceFileEvents",
  "DeviceNetworkEvents",
  "DeviceRegistryEvents",
  "DeviceEvents",
  "DeviceLogonEvents",
  "DeviceImageLoadEvents",
  "imProcessCreate",
  "imFileEvent",
  "imWebSession",
  "imRegistry",
  "_Im_WebSession",
  "_Im_ProcessCreate",
  "_Im_FileEvent",
  "_Im_NetworkSession",
  "_Im_Dns",
  "imDns",
  "imNetworkSession",
  "CommonSecurityLog",
  "SigninLogs",
  "AuditLogs",
  "OfficeActivity",
  "AWSCloudTrail",
  "AzureDiagnostics",
  "AzureActivity",
  "AADServicePrincipalSignInLogs",
  "AADNonInteractiveUserSignInLogs",
  "AADManagedIdentitySignInLogs",
  "IdentityDirectoryEvents",
  "IdentityLogonEvents",
  "IdentityQueryEvents",
  "EmailEvents",
  "UrlClickEvents",
  "CloudAppEvents",
  "DnsEvents",
  "W3CIISLog",
  "Syslog",
  "WindowsEvent",
  "SecurityAlert",
  "BehaviorAnalytics",
  "AppServiceHTTPLogs",
  "FunctionAppLogs",
];

const KQL_IGNORED_IDENTIFIERS = new Set([
  "let",
  "union",
  "search",
  "where",
  "project",
  "extend",
  "summarize",
  "datatable",
  "print",
  "range",
  "externaldata",
  "set",
  "declare",
  "restrict",
  "destination",
  "source",
  "dns",
  "file",
  "process",
]);

function extractKqlTables(kqlRule) {
  const raw = String(kqlRule || "");
  const stripped = raw
    .split(/\r?\n/)
    .map((line) => line.replace(/\/\/.*$/, ""))
    .join("\n");

  const found = [];
  for (const tbl of KNOWN_KQL_TABLES) {
    if (new RegExp(`\\b${tbl}\\b`).test(stripped)) {
      found.push(tbl);
    }
  }
  if (/^\s*Event(?:\s|\||$)/m.test(stripped)) {
    found.push("Event");
  }
  if (found.length > 0) return found;

  for (const line of stripped.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || /^let\b/i.test(trimmed)) continue;
    const m = trimmed.match(/^([A-Za-z_][A-Za-z0-9_]*)\b/);
    if (m && !KQL_IGNORED_IDENTIFIERS.has(m[1].toLowerCase())) {
      return [m[1]];
    }
  }
  return ["Sentinel"];
}

function normalizeKqlBody(kql) {
  return String(kql || "").replace(/\s+/g, " ").trim().toLowerCase();
}

function normalizeSentinelKql(rawKql) {
  let kql = String(rawKql || "").replace(/\bTimestamp\b/g, "TimeGenerated").trim();
  if (!kql) return kql;

  if (!/\bago\s*\(/i.test(kql)) {
    const lines = kql.split(/\r?\n/);
    const firstCodeIdx = lines.findIndex((l) => {
      const t = l.trim();
      return t.length > 0 && !t.startsWith("//");
    });

    if (firstCodeIdx >= 0) {
      const firstLine = lines[firstCodeIdx].trim();
      if (/^(let|union)\b/i.test(firstLine)) {
        kql = `// Sentinel time filter: apply workspace time picker (recommended: TimeGenerated > ago(24h))\n${kql}`;
      } else {
        const pipeIdx = lines[firstCodeIdx].indexOf("|");
        if (pipeIdx > 0) {
          const tablePart = lines[firstCodeIdx].slice(0, pipeIdx).trimEnd();
          const restPart = lines[firstCodeIdx].slice(pipeIdx).trimStart();
          lines.splice(firstCodeIdx, 1, tablePart, "| where TimeGenerated > ago(24h)", restPart);
        } else {
          lines.splice(firstCodeIdx + 1, 0, "| where TimeGenerated > ago(24h)");
        }
        kql = lines.join("\n");
      }
    }
  }

  return kql;
}

function extractItems(xml, feed) {
  const items = [];
  const matches = xml.matchAll(/<item[^>]*>([\s\S]*?)<\/item>/g);
  for (const m of matches) {
    const block = m[1];
    const rawTitle = block.match(/<title><!\[CDATA\[([\s\S]*?)\]\]><\/title>/)?.[1] || block.match(/<title>([\s\S]*?)<\/title>/)?.[1] || "";
    const title = decodeEntities(rawTitle).trim();
    const rawDesc =
      block.match(/<description><!\[CDATA\[([\s\S]*?)\]\]><\/description>/)?.[1] ||
      block.match(/<description[^>]*>([\s\S]*?)<\/description>/)?.[1] ||
      "";
    const description = stripHtml(rawDesc).slice(0, 280);
    const url = (block.match(/<link>([\s\S]*?)<\/link>/)?.[1] || "").trim();
    const pub = (block.match(/<pubDate>([\s\S]*?)<\/pubDate>/)?.[1] || block.match(/<dc:date>([\s\S]*?)<\/dc:date>/)?.[1] || "").trim();
    const srcMatch = block.match(/<source[^>]*>([\s\S]*?)<\/source>/)?.[1];
    const source = srcMatch ? decodeEntities(srcMatch).trim() : feed.name;
    let dateStr = new Date().toISOString().slice(0, 10);
    if (pub) {
      const parsed = new Date(pub);
      if (!Number.isNaN(parsed.getTime())) dateStr = parsed.toISOString().slice(0, 10);
    }
    if (title && url) {
      items.push({ title, description, url, source, region_hint: feed.region, language: feed.lang, published_at: dateStr });
    }
  }
  return items.slice(0, 12);
}

async function fetchRansomwareLiveAPAC() {
  try {
    const res = await fetch("https://api.ransomware.live/v2/recentvictims", {
      headers: { "User-Agent": "apac-cyber-intel-seed/0.1" },
    });
    if (!res.ok) return [];
    const data = await res.json();
    if (!Array.isArray(data)) return [];
    return data
      .filter((v) => APAC_COUNTRIES.has((v.country || "").toUpperCase()))
      .slice(0, 25)
      .map((v) => ({
        title: `${v.victim || "Unnamed Organization"} claimed by ${v.group || "Ransomware Group"} (${v.country})`,
        description: stripHtml(v.description || "").slice(0, 280),
        url: v.post_url || v.website || "https://www.ransomware.live/",
        source: `Ransomware.live (${v.group || "leak"})`,
        region_hint: (v.country || "APAC").toUpperCase(),
        language: "en",
        published_at: (v.discovered || v.published || new Date().toISOString()).slice(0, 10),
      }));
  } catch (err) {
    console.warn("[APAC] Ransomware.live fetch failed:", err.message);
    return [];
  }
}

async function main() {
  const seen = new Set();
  const articles = [];

  for (const feed of FEEDS) {
    try {
      const res = await fetch(feed.url, { headers: { "User-Agent": "apac-cyber-intel-seed/0.1" } });
      if (!res.ok) continue;
      const xml = await res.text();
      for (const item of extractItems(xml, feed)) {
        if (!seen.has(item.url)) {
          seen.add(item.url);
          articles.push(item);
        }
      }
      console.log(`[${feed.region}] ${feed.name}: ok`);
    } catch (err) {
      console.warn(`[${feed.region}] ${feed.name} failed:`, err.message);
    }
  }

  const rwItems = await fetchRansomwareLiveAPAC();
  for (const item of rwItems) {
    if (!seen.has(item.url)) {
      seen.add(item.url);
      articles.push(item);
    }
  }

  articles.sort((a, b) => b.published_at.localeCompare(a.published_at));

  const incidents = articles.slice(0, 60).map((a, idx) => {
    const combinedText = a.description ? `${a.title} ${a.description}` : a.title;
    const attack_type = classifyAttack(combinedText);
    const attack_surface = classifyAttackSurface(combinedText, [], attack_type);
    const { mitre_tactic, mitre_technique } = inferMitre(combinedText, attack_type, "Execution", "T1059");
    const summary =
      a.description && a.description.toLowerCase() !== a.title.toLowerCase() && !a.description.startsWith(a.title)
        ? `${a.title} — ${a.description}`
        : a.description && a.description.length > a.title.length
          ? a.description
          : a.title;
    return {
      id: `APAC-${String(idx + 1).padStart(4, "0")}`,
      victim: a.title.split(" - ")[0].slice(0, 96),
      country_region: a.region_hint,
      sector: "Multi-Sector",
      attack_type,
      attack_surface,
      mitre_tactic,
      mitre_technique,
      severity: classifySeverity(attack_type),
      confidence: 0.82,
      reported_date: a.published_at,
      summary,
      articles: [
        {
          title: a.title,
          source: a.source,
          language: a.language,
          url: a.url,
          published_at: a.published_at,
        },
      ],
    };
  });

  const payload = {
    meta: {
      generated_at: new Date().toISOString(),
      llm_model: "Live APAC RSS/CERT + Ransomware.live Sync (enrichable via Qwen4-35B-A3B-Cyber Colab)",
      embedding_model: "intfloat/multilingual-e5-small",
      raw_articles_ingested: articles.length,
      candidate_clusters: incidents.length,
      confirmed_incidents: incidents.length,
      source: "github-pages-live-sync",
    },
    incidents,
  };

  const outDir = path.resolve("public");
  fs.mkdirSync(outDir, { recursive: true });

  if (incidents.length > 0) {
    fs.writeFileSync(path.join(outDir, "bootstrap.json"), JSON.stringify(payload, null, 2), "utf-8");
    console.log(`Wrote ${incidents.length} live APAC incidents (through ${incidents[0].reported_date}) to public/bootstrap.json`);
  }

  // Also emit machine-readable KQL-only stream for Microsoft Sentinel dashboards
  // + ingest vendor research RSS + all 1,054+ KQL detections from offensive-ai-intel
  const kqlSrc = fs.readFileSync(path.resolve("src/data/kql-detections.ts"), "utf-8");
  const arrMatch = kqlSrc.match(/export const SENTINEL_KQL_DETECTIONS[\s\S]*?=\s*(\[[\s\S]*\]);/);
  const baseRules = arrMatch ? new Function(`return (${arrMatch[1]})`)() : [];

  // 1. Fetch live CISA KEV (Known Exploited Vulnerabilities) for widespread CVE linking
  let kevCves = [];
  try {
    const kevRes = await fetch("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", {
      headers: { "User-Agent": "apac-cyber-intel-seed/0.1" },
    });
    if (kevRes.ok) {
      const kevJson = await kevRes.json();
      const vulns = Array.isArray(kevJson?.vulnerabilities) ? kevJson.vulnerabilities : [];
      vulns.sort((a, b) => (b.dateAdded || "").localeCompare(a.dateAdded || ""));
      kevCves = vulns.slice(0, 50).map((v) => ({
        cve: v.cveID,
        vendor_product: `${v.vendorProject || ""} ${v.product || ""}`.trim(),
        name: v.vulnerabilityName || "",
        date_added: v.dateAdded || "",
        ransomware_use: v.knownRansomwareCampaignUse === "Known",
        source: "CISA KEV",
      }));
      console.log(`[CISA KEV] Loaded ${kevCves.length} latest actively exploited CVEs.`);
    }
  } catch (err) {
    console.warn("[CISA KEV] Fetch failed:", err.message);
  }

  // 2. Fetch 10 vendor research RSS feeds and MERGE each report into its matching canonical KQL rule (zero duplicate KQL!)
  const RESEARCH_FEEDS = [
    { name: "Elastic Security Labs", url: "https://www.elastic.co/security-labs/rss/feed.xml", limit: 15 },
    { name: "Datadog Security Labs", url: "https://securitylabs.datadoghq.com/rss/feed.xml", limit: 10 },
    { name: "Microsoft Security Blog", url: "https://www.microsoft.com/en-us/security/blog/feed/", limit: 10 },
    { name: "BleepingComputer", url: "https://www.bleepingcomputer.com/feed/", limit: 12 },
    { name: "The Hacker News", url: "https://feeds.feedburner.com/TheHackersNews", limit: 12 },
    { name: "The Record", url: "https://therecord.media/feed", limit: 12 },
    { name: "SentinelOne Labs", url: "https://www.sentinelone.com/labs/feed/", limit: 10 },
    { name: "Palo Alto Unit 42", url: "https://unit42.paloaltonetworks.com/feed/", limit: 10 },
    { name: "Google TI / Mandiant", url: "https://cloudblog.withgoogle.com/topics/threat-intelligence/rss/", limit: 10 },
    { name: "Huntress Labs", url: "https://www.huntress.com/blog/rss.xml", limit: 8 },
    { name: "Wiz Threat Research", url: "https://www.wiz.io/feed/rss.xml", limit: 8 },
    { name: "The DFIR Report", url: "https://thedfirreport.com/feed/", limit: 8 },
  ];

  const ruleMap = new Map(
    baseRules.map((r) => [
      r.id,
      {
        ...r,
        platform: r.platform || "Microsoft Sentinel",
        family: (r.family || "apac-curated").toLowerCase(),
        attack_surface:
          r.attack_surface === "Endpoint / Kernel"
            ? "Endpoint / EDR"
            : r.attack_surface ||
              classifyAttackSurface(`${r.title} ${r.description} ${r.vuln_rationale}`, r.tables, r.attack_type),
        research_sources: [],
        linked_cves: [],
      },
    ])
  );

  function routePostToRuleId(title) {
    const t = title.toLowerCase();
    if (/oauth|consent|app registration|graph api/.test(t)) return "ELASTIC-KQL-005";
    if (/entra|device code|aitm|token|phish|okta|sso|identity/.test(t)) return "APAC-KQL-004";
    if (/\bai\b|llm|agent|prompt|mcp|ollama|copilot/.test(t)) return "APAC-KQL-010";
    if (/deepfake|bec|inbox|invoice|wire fraud/.test(t)) return "APAC-KQL-003";
    if (/kernel|driver|byovd|etw|amsi|win32k|clfs|rootkit/.test(t)) return "APAC-KQL-008";
    if (/ransomware|encrypt|extort|shadow/.test(t)) return "APAC-KQL-001";
    if (/supply chain|npm|pypi|ci\/cd|jenkins|github action/.test(t)) return "APAC-KQL-007";
    if (/key vault|ddos|waf|azure|aws|gcp|cloud|kubernetes|k8s/.test(t)) return "APAC-KQL-011";
    if (/cve-|zero.?day|rce|exploit|webshell|ivanti|fortinet|pan-os|sharepoint|confluence|citrix/.test(t)) return "APAC-KQL-006";
    if (/log clear|evasion|siem|sentinel|defender|tamper/.test(t)) return "APAC-KQL-012";
    if (/exfil|breach|leak|data theft|sharepoint/.test(t)) return "APAC-KQL-002";
    return "APAC-KQL-009";
  }

  let totalMergedPosts = 0;
  for (const rf of RESEARCH_FEEDS) {
    try {
      const rRes = await fetch(rf.url, { headers: { "User-Agent": "apac-cyber-intel-seed/0.1" } });
      if (!rRes.ok) continue;
      const rXml = await rRes.text();
      const rItems = extractItems(rXml, { region: "GLOBAL", lang: "en", name: rf.name }).slice(0, rf.limit);
      for (const post of rItems) {
        const targetId = routePostToRuleId(post.title);
        const rule = ruleMap.get(targetId);
        if (rule) {
          rule.research_sources.push({
            vendor: rf.name,
            title: post.title,
            url: post.url,
            published_at: post.published_at,
            category: rule.category,
          });
          totalMergedPosts++;
        }
        // Extract any CVE mentioned directly in the research headline or description
        const cveMatches = `${post.title} ${post.description || ""}`.match(/CVE-\d{4}-\d{4,7}/gi) || [];
        for (const cve of cveMatches) {
          if (rule && !rule.linked_cves.some((c) => c.cve === cve.toUpperCase())) {
            rule.linked_cves.push({
              cve: cve.toUpperCase(),
              vendor_product: rf.name,
              name: post.title.slice(0, 90),
              date_added: post.published_at,
              source: "Observed Feed",
            });
          }
        }
      }
      console.log(`[${rf.name}] Merged ${rItems.length} reports into canonical KQL rules.`);
    } catch (err) {
      console.warn(`[${rf.name}] Fetch failed:`, err.message);
    }
  }

  // 3. Link CISA KEV CVEs + APAC incidents to each curated canonical rule
  const enrichedBaseRules = Array.from(ruleMap.values()).map((rule) => {
    const matched = incidents.filter((inc) => inc.attack_type === rule.attack_type);
    const kws = (rule.cve_keywords || []).map((k) => k.toLowerCase());
    for (const kv of kevCves) {
      const hay = `${kv.vendor_product} ${kv.name}`.toLowerCase();
      if (kws.some((kw) => hay.includes(kw)) && !rule.linked_cves.some((c) => c.cve === kv.cve)) {
        rule.linked_cves.push({ ...kv });
      }
    }
    return {
      ...rule,
      research_sources: rule.research_sources.slice(0, 15),
      linked_cves: rule.linked_cves.slice(0, 10),
      linked_incident_count: matched.length,
      linked_regions: Array.from(new Set(matched.map((m) => m.country_region))),
      linked_incident_ids: matched.slice(0, 10).map((m) => m.id),
      linked_incidents: matched.slice(0, 15).map((m) => ({
        id: m.id,
        victim: m.victim,
        country_region: m.country_region,
        reported_date: m.reported_date,
        source: m.articles?.[0]?.source || "",
        url: m.articles?.[0]?.url || "",
      })),
    };
  });

  // 3b. Fetch FIRST EPSS scores for top 40 unique CVEs and attach epss_score (0-1) to linked_cves
  const epssMap = new Map();
  const uniqueCvesForEpss = Array.from(
    new Set([
      ...enrichedBaseRules.flatMap((r) => (r.linked_cves || []).map((c) => c.cve)),
      ...kevCves.map((k) => k.cve),
    ])
  )
    .filter((c) => /^CVE-\d{4}-\d{4,7}$/i.test(c))
    .slice(0, 40);

  if (uniqueCvesForEpss.length > 0) {
    try {
      const epssUrl = `https://api.first.org/data/v1/epss?cve=${uniqueCvesForEpss.join(",")}`;
      const epssRes = await fetch(epssUrl, {
        headers: { "User-Agent": "apac-cyber-intel-seed/0.1" },
      });
      if (epssRes.ok) {
        const epssJson = await epssRes.json();
        const rows = Array.isArray(epssJson?.data) ? epssJson.data : [];
        for (const row of rows) {
          const score = Number.parseFloat(row?.epss);
          if (row?.cve && Number.isFinite(score) && score >= 0 && score <= 1) {
            epssMap.set(String(row.cve).toUpperCase(), Number(score.toFixed(5)));
          }
        }
        console.log(`[FIRST EPSS] Loaded EPSS scores for ${epssMap.size}/${uniqueCvesForEpss.length} CVEs.`);
      } else {
        console.warn(`[FIRST EPSS] HTTP ${epssRes.status}`);
      }
    } catch (err) {
      console.warn("[FIRST EPSS] Fetch failed:", err.message);
    }
  }

  for (const rule of enrichedBaseRules) {
    for (const cveObj of rule.linked_cves || []) {
      const score = epssMap.get(String(cveObj.cve || "").toUpperCase());
      if (typeof score === "number") {
        cveObj.epss_score = score;
      }
    }
  }

  // 4. Fetch ALL KQL detections from offensive-ai-intel and normalize into KqlDetection schema
  const OAI_LIBRARY_URL = "https://raw.githubusercontent.com/fareedfauzi/offensive-ai-intel/main/data/detection-library.json";
  let importedKqlRules = [];
  try {
    const oaiRes = await fetch(OAI_LIBRARY_URL, { headers: { "User-Agent": "apac-cyber-intel-seed/0.1" } });
    if (oaiRes.ok) {
      const oaiData = await oaiRes.json();
      const rawKql = (Array.isArray(oaiData?.rules) ? oaiData.rules : []).filter(
        (r) =>
          r &&
          r.format === "KQL" &&
          !/^elastic\b/i.test(String(r.platform || "").trim()) &&
          typeof r.rule === "string" &&
          r.rule.trim().length > 0
      );
      importedKqlRules = rawKql.map((r) => {
        const title = String(r.title || r.filename || "Offensive AI KQL Detection").trim();
        const description = String(r.description || title).trim();
        const platform = String(r.platform || "Microsoft Sentinel").trim();
        const family = String(r.family || "general").trim().toLowerCase();
        const category = String(r.category || "Offensive AI Detection").trim();
        const normalizedKql = normalizeSentinelKql(r.rule);
        const combinedMeta = `${title} ${description}`;
        const attack_type = classifyAttack(combinedMeta);
        const tables = extractKqlTables(normalizedKql);
        const attack_surface = classifyAttackSurface(`${combinedMeta} ${family} ${r.filename || ""}`, tables, attack_type);
        const isCritical = /ransomware|\brce\b|credential|lsass|bypass|exploit/i.test(combinedMeta);
        const severity = isCritical ? "Critical" : "High";
        const { mitre_tactic, mitre_technique } = inferMitre(
          `${combinedMeta} ${normalizedKql}`,
          attack_type,
          "Execution",
          "T1059"
        );
        const sourceUrl =
          r.sources?.[0]?.url || "https://fareedfauzi.github.io/offensive-ai-intel/detections/?format=KQL";

        return {
          id: `OAI-${String(r.id || "").slice(0, 10).toUpperCase()}`,
          title,
          platform,
          family,
          category,
          attack_type,
          attack_surface,
          severity,
          mitre_tactic,
          mitre_technique,
          tables,
          query_frequency: "1h",
          query_period: "24h",
          source_name: `Offensive AI Intel (${platform || "KQL"})`,
          source_url: sourceUrl,
          description,
          vuln_rationale: `Offensive AI IR detection targeting ${family} tooling/tradecraft on ${platform} (${tables.join(", ")}).`,
          cve_keywords: [family],
          kql: normalizedKql,
        };
      });
      console.log(`[Offensive AI Intel] Fetched ${importedKqlRules.length} KQL rules from detection-library.json (Elastic excluded).`);
    } else {
      console.warn(`[Offensive AI Intel] HTTP ${oaiRes.status} fetching detection-library.json`);
    }
  } catch (err) {
    console.warn("[Offensive AI Intel] Fetch failed:", err.message);
  }

  // Helper: proper indentation-aware YAML scalar/block extractor (never truncates at line 1)
  function extractYamlBlock(yamlText, key) {
    const lines = yamlText.split(/\r?\n/);
    const startIdx = lines.findIndex((l) => new RegExp(`^${key}:\\s*`).test(l));
    if (startIdx === -1) return "";
    const firstVal = lines[startIdx].replace(new RegExp(`^${key}:\\s*`), "").trim();
    if (firstVal && !/^[|>][+-]?$/.test(firstVal)) {
      return firstVal.replace(/^['"]|['"]$/g, "").trim();
    }
    const collected = [];
    let baseIndent = null;
    for (let i = startIdx + 1; i < lines.length; i++) {
      const line = lines[i];
      if (line.trim() === "") {
        collected.push("");
        continue;
      }
      const indent = line.match(/^(\s*)/)[1].length;
      if (indent === 0 && /^[a-zA-Z0-9_-]+:/.test(line)) break;
      if (baseIndent === null) baseIndent = indent;
      collected.push(line.slice(Math.min(indent, baseIndent)));
    }
    return collected.join("\n").trim();
  }

  // Strict KQL linter: rejects truncated queries, unresolved {{...}} templates, unbalanced parens, or non-Sentinel syntax
  function lintSentinelKql(kql) {
    if (!kql || typeof kql !== "string") return { ok: false, reason: "empty" };
    const codeLines = kql
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l && !l.startsWith("//"));
    const code = codeLines.join("\n");
    if (code.length < 40) return { ok: false, reason: "too_short" };
    if (!code.includes("|")) return { ok: false, reason: "missing_pipe_operator" };
    if (/\{\{[^}]+\}\}/.test(code)) return { ok: false, reason: "unresolved_template_placeholder" };
    if (/\bTimestamp\b/.test(code)) return { ok: false, reason: "defender_timestamp_leak" };
    // Must not end on a standalone `let ... = ...;` with no actual query body
    const nonLetLines = codeLines.filter((l) => !/^let\s+/i.test(l));
    if (nonLetLines.length === 0) return { ok: false, reason: "only_let_statements" };
    // Balanced parentheses check (ignoring strings)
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
        if (depth < 0) return { ok: false, reason: "unbalanced_parens" };
      }
    }
    if (depth !== 0) return { ok: false, reason: "unbalanced_parens" };
    return { ok: true };
  }

  // 4b. Ingest official Microsoft Sentinel Hunting Queries directly from Azure/Azure-Sentinel
  const azureSentinelRules = [];
  const ghHeaders = {
    "User-Agent": "apac-cyber-intel-seed/0.1",
    Accept: "application/vnd.github+json",
    ...(process.env.GITHUB_TOKEN ? { Authorization: `Bearer ${process.env.GITHUB_TOKEN}` } : {}),
  };
  const AZURE_HUNT_DIRS = [
    { dir: "SigninLogs", surface: "Account Takeover / Identity" },
    { dir: "AuditLogs", surface: "Cloud Control Plane" },
    { dir: "OfficeActivity", surface: "Email / Collaboration" },
  ];
  for (const { dir, surface } of AZURE_HUNT_DIRS) {
    try {
      const listRes = await fetch(`https://api.github.com/repos/Azure/Azure-Sentinel/contents/Hunting%20Queries/${dir}`, { headers: ghHeaders });
      if (!listRes.ok) continue;
      const entries = (await listRes.json()).filter((e) => e.name?.endsWith(".yaml") && e.download_url).slice(0, 12);
      let dirAdded = 0;
      for (const entry of entries) {
        try {
          const yRes = await fetch(entry.download_url, { headers: { "User-Agent": "apac-cyber-intel-seed/0.1" } });
          if (!yRes.ok) continue;
          const yaml = await yRes.text();
          const name = extractYamlBlock(yaml, "name") || entry.name.replace(/\.yaml$/, "");
          const rawDesc = extractYamlBlock(yaml, "description").replace(/\s+/g, " ").trim();
          const desc = (rawDesc || name).slice(0, 320);
          let rawQuery = extractYamlBlock(yaml, "query");
          if (!rawQuery) continue;
          // Resolve Sentinel Hunting YAML time placeholders so queries run out-of-the-box in Log Analytics
          rawQuery = rawQuery
            .replace(/todatetime\(\s*['"]\{\{StartTimeISO\}\}['"]\s*\)/gi, "ago(7d)")
            .replace(/todatetime\(\s*['"]\{\{EndTimeISO\}\}['"]\s*\)/gi, "now()")
            .replace(/['"]\{\{StartTimeISO\}\}['"]/gi, "ago(7d)")
            .replace(/['"]\{\{EndTimeISO\}\}['"]/gi, "now()");
          const normalizedKql = normalizeSentinelKql(rawQuery);
          const lint = lintSentinelKql(normalizedKql);
          if (!lint.ok) {
            console.warn(`[Azure-Sentinel] Skipped ${entry.name}: failed KQL lint (${lint.reason})`);
            continue;
          }
          const tech = (yaml.match(/T1\d{3}(?:\.\d{3})?/) || ["T1078"])[0];
          const tactic = (yaml.match(/tactics:\s*\n\s*-\s*([A-Za-z]+)/)?.[1] || "Discovery").trim();
          const slug = entry.name.replace(/\.yaml$/, "").replace(/[^A-Za-z0-9]/g, "").slice(0, 14).toUpperCase();
          azureSentinelRules.push({
            id: `MS-HUNT-${slug}`,
            title: `[Microsoft Sentinel] ${name}`,
            attack_type: classifyAttack(`${name} ${desc}`),
            category: "Official Sentinel Hunt",
            platform: "Microsoft Sentinel",
            family: "microsoft-sentinel",
            attack_surface: surface,
            severity: "High",
            mitre_tactic: tactic,
            mitre_technique: tech,
            tables: [dir],
            query_frequency: "1h",
            query_period: "24h",
            source_name: `Azure/Azure-Sentinel (${dir})`,
            source_url: entry.html_url || `https://github.com/Azure/Azure-Sentinel/tree/master/Hunting%20Queries/${dir}`,
            description: desc,
            vuln_rationale: `Official Microsoft Sentinel hunting query from Azure/Azure-Sentinel targeting ${dir} (${surface}).`,
            kql: normalizedKql,
          });
          dirAdded++;
        } catch {
          // skip malformed yaml
        }
      }
      console.log(`[Azure-Sentinel] Ingested ${dirAdded} lint-verified hunting queries from ${dir}.`);
    } catch (err) {
      console.warn(`[Azure-Sentinel] ${dir} fetch failed:`, err.message);
    }
  }

  // 5. Deduplicate AND lint-check across baseRules + Azure-Sentinel + imported rules
  const seenBodies = new Set();
  const seenIds = new Set();
  const allDetections = [];
  let duplicateBodiesSkipped = 0;
  let lintFailedSkipped = 0;

  for (const rule of [...enrichedBaseRules, ...azureSentinelRules, ...importedKqlRules]) {
    const lint = lintSentinelKql(rule.kql);
    if (!lint.ok) {
      lintFailedSkipped++;
      continue;
    }
    const normBody = normalizeKqlBody(rule.kql);
    if (!normBody) continue;
    if (seenBodies.has(normBody)) {
      duplicateBodiesSkipped++;
      continue;
    }
    seenBodies.add(normBody);

    let ruleId = rule.id;
    if (seenIds.has(ruleId)) {
      let suffix = 2;
      while (seenIds.has(`${ruleId}-${suffix}`)) suffix++;
      ruleId = `${ruleId}-${suffix}`;
    }
    seenIds.add(ruleId);
    allDetections.push(ruleId === rule.id ? rule : { ...rule, id: ruleId });
  }
  console.log(`[KQL Linter] Passed: ${allDetections.length} | Rejected by linter: ${lintFailedSkipped} | Duplicate bodies skipped: ${duplicateBodiesSkipped}`);

  // 5b. Diff against previous live kql-stream.json so brand-new KQL rules get tagged `is_new: true`
  const NEW_WINDOW_MS = 7 * 24 * 60 * 60 * 1000;
  const nowMs = Date.now();
  const nowIso = payload.meta.generated_at;
  const prevFirstSeen = new Map();
  let hadPrevBaseline = false;
  const prevUrl = process.env.PREV_KQL_STREAM_URL || "https://joyce0225.github.io/apac-cyber-intel/kql-stream.json";
  try {
    const pRes = await fetch(prevUrl, { headers: { "User-Agent": "apac-cyber-intel-seed/0.1" } });
    if (pRes.ok) {
      const pJson = await pRes.json();
      if (Array.isArray(pJson?.detections) && pJson.detections.length > 0) {
        hadPrevBaseline = true;
        const fallbackBaseline = new Date(nowMs - 14 * 24 * 60 * 60 * 1000).toISOString();
        for (const d of pJson.detections) {
          if (d?.id) prevFirstSeen.set(d.id, d.first_seen_at || fallbackBaseline);
        }
        console.log(`[KQL Diff] Loaded ${prevFirstSeen.size} previously known KQL IDs from live stream.`);
      }
    }
  } catch (err) {
    console.warn("[KQL Diff] Could not fetch previous live kql-stream.json:", err.message);
  }

  const brandNewThisRun = [];
  for (const r of allDetections) {
    if (hadPrevBaseline) {
      if (prevFirstSeen.has(r.id)) {
        r.first_seen_at = prevFirstSeen.get(r.id);
        r.is_new = nowMs - new Date(r.first_seen_at).getTime() <= NEW_WINDOW_MS;
      } else {
        r.first_seen_at = nowIso;
        r.is_new = true;
        brandNewThisRun.push(r);
      }
    } else {
      r.first_seen_at = nowIso;
      r.is_new = false;
    }
  }

  // Sort NEW rules to the very top (newest first), then curated rules, then Critical/High
  allDetections.sort((a, b) => {
    if (Boolean(a.is_new) !== Boolean(b.is_new)) return a.is_new ? -1 : 1;
    if (a.is_new && b.is_new && a.first_seen_at !== b.first_seen_at) {
      return (b.first_seen_at || "").localeCompare(a.first_seen_at || "");
    }
    const aCur = a.id.startsWith("OAI-") ? 1 : 0;
    const bCur = b.id.startsWith("OAI-") ? 1 : 0;
    if (aCur !== bCur) return aCur - bCur;
    return 0;
  });

  const newRules = allDetections.filter((r) => r.is_new);

  // Compute platform & attack_surface breakdowns
  const platform_breakdown = {};
  const attack_surface_breakdown = {};
  for (const r of allDetections) {
    const p = r.platform || "Microsoft Sentinel";
    platform_breakdown[p] = (platform_breakdown[p] || 0) + 1;
    const s = r.attack_surface || "Endpoint / EDR";
    attack_surface_breakdown[s] = (attack_surface_breakdown[s] || 0) + 1;
  }

  // 6. Build merged_by_table consolidated Sentinel hunting queries
  // Cap each table bundle's kql to up to 25 representative rules so kql-stream.json stays < 5 MB
  const MAX_RULES_PER_TABLE_BUNDLE = 25;
  const tableGroups = new Map();
  for (const rule of allDetections) {
    for (const tbl of rule.tables || ["Sentinel"]) {
      if (!tableGroups.has(tbl)) tableGroups.set(tbl, []);
      tableGroups.get(tbl).push(rule);
    }
  }
  const merged_by_table = Array.from(tableGroups.entries())
    .sort((a, b) => b[1].length - a[1].length)
    .map(([table, rules]) => {
      // Prioritize NEW rules, then curated APAC/Elastic rules, then Critical/High
      const prioritized = [...rules].sort((a, b) => {
        if (Boolean(a.is_new) !== Boolean(b.is_new)) return a.is_new ? -1 : 1;
        const aCurated = a.id.startsWith("OAI-") ? 1 : 0;
        const bCurated = b.id.startsWith("OAI-") ? 1 : 0;
        if (aCurated !== bCurated) return aCurated - bCurated;
        const sevRank = { Critical: 0, High: 1, Medium: 2, Low: 3 };
        return (sevRank[a.severity] ?? 9) - (sevRank[b.severity] ?? 9);
      });
      const sample = prioritized.slice(0, MAX_RULES_PER_TABLE_BUNDLE);
      const header =
        rules.length > MAX_RULES_PER_TABLE_BUNDLE
          ? `// Table: ${table} — ${rules.length} total KQL rules (showing ${sample.length} representative rules; full set in detections[])\n\n`
          : `// Table: ${table} — ${rules.length} KQL rules\n\n`;
      return {
        table,
        rule_count: rules.length,
        bundled_rule_count: sample.length,
        rule_ids: rules.map((r) => r.id),
        mitre_techniques: Array.from(new Set(rules.map((r) => r.mitre_technique))),
        linked_cve_count: Array.from(new Set(rules.flatMap((r) => (r.linked_cves || []).map((c) => c.cve)))).length,
        kql:
          header +
          sample
            .map((r) => `// === [${r.id}] ${r.title} (${r.mitre_technique}) ===\n${r.kql}`)
            .join("\n\n// ------------------------------------------------------------\n\n"),
      };
    });

  const kqlPayload = {
    schema: "sentinel-kql-stream/v2",
    siem: "Microsoft Sentinel",
    generated_at: payload.meta.generated_at,
    deduplicated: true,
    duplicate_bodies_skipped: duplicateBodiesSkipped,
    curated_rule_count: enrichedBaseRules.length,
    imported_oai_kql_count: importedKqlRules.length,
    merged_research_reports: totalMergedPosts,
    cisa_kev_loaded: kevCves.length,
    new_window_days: 7,
    new_count: newRules.length,
    new_this_run_count: brandNewThisRun.length,
    new_rule_ids: newRules.map((r) => r.id),
    platform_breakdown,
    attack_surface_breakdown,
    count: allDetections.length,
    detections: allDetections,
    merged_by_table,
  };
  const kqlOutPath = path.join(outDir, "kql-stream.json");
  fs.writeFileSync(kqlOutPath, JSON.stringify(kqlPayload), "utf-8");
  const sizeBytes = fs.statSync(kqlOutPath).size;
  console.log(
    `Wrote ${allDetections.length} deduplicated KQL rules (${newRules.length} NEW, ${brandNewThisRun.length} brand-new this run) + ${merged_by_table.length} table bundles to public/kql-stream.json (${(sizeBytes / (1024 * 1024)).toFixed(2)} MB)`
  );

  // Optional webhook notification (Teams / Slack / Discord / Sentinel Logic App) when brand-new KQL rules arrive
  if (brandNewThisRun.length > 0 && process.env.NOTIFY_WEBHOOK_URL) {
    try {
      const summaryLines = brandNewThisRun.slice(0, 10).map((r) => `• [${r.id}] ${r.title} (${r.attack_surface} | ${r.mitre_technique})`);
      await fetch(process.env.NOTIFY_WEBHOOK_URL, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          text: `🆕 ${brandNewThisRun.length} new Microsoft Sentinel KQL detection(s) synced to APAC Cyber Intel:\n${summaryLines.join("\n")}\nhttps://joyce0225.github.io/apac-cyber-intel/`,
          new_count: brandNewThisRun.length,
          detections: brandNewThisRun.slice(0, 10).map((r) => ({ id: r.id, title: r.title, attack_surface: r.attack_surface, mitre_technique: r.mitre_technique, tables: r.tables })),
        }),
      });
      console.log(`[Webhook] Sent notification for ${brandNewThisRun.length} brand-new KQL rules.`);
    } catch (err) {
      console.warn("[Webhook] Notification failed:", err.message);
    }
  }

  if (process.env.UPSTASH_REDIS_REST_URL && process.env.UPSTASH_REDIS_REST_TOKEN) {
    const redis = new Redis({
      url: process.env.UPSTASH_REDIS_REST_URL,
      token: process.env.UPSTASH_REDIS_REST_TOKEN,
    });
    await redis.set("apac:incidents:latest", incidents);
    await redis.set("apac:seed-meta", payload.meta);
    console.log("Published live incidents to Upstash Redis.");
  }
}

main();
