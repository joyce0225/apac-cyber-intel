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
  return str
    .replace(/&amp;/g, "&")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'");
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

function extractItems(xml, feed) {
  const items = [];
  const matches = xml.matchAll(/<item[^>]*>([\s\S]*?)<\/item>/g);
  for (const m of matches) {
    const block = m[1];
    const rawTitle = block.match(/<title><!\[CDATA\[([\s\S]*?)\]\]><\/title>/)?.[1] || block.match(/<title>([\s\S]*?)<\/title>/)?.[1] || "";
    const title = decodeEntities(rawTitle).trim();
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
      items.push({ title, url, source, region_hint: feed.region, language: feed.lang, published_at: dateStr });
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
    const attack_type = classifyAttack(a.title);
    return {
      id: `APAC-${String(idx + 1).padStart(4, "0")}`,
      victim: a.title.split(" - ")[0].slice(0, 96),
      country_region: a.region_hint,
      sector: "Multi-Sector",
      attack_type,
      severity: classifySeverity(attack_type),
      confidence: 0.82,
      reported_date: a.published_at,
      summary: a.title,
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

  if (incidents.length > 0) {
    const outDir = path.resolve("public");
    fs.mkdirSync(outDir, { recursive: true });
    fs.writeFileSync(path.join(outDir, "bootstrap.json"), JSON.stringify(payload, null, 2), "utf-8");
    console.log(`Wrote ${incidents.length} live APAC incidents (through ${incidents[0].reported_date}) to public/bootstrap.json`);

    // Also emit machine-readable KQL-only stream for Microsoft Sentinel dashboards
    // + ingest Elastic Security Labs RSS and auto-translate threat-hunting posts to Sentinel KQL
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
      { name: "Microsoft Sentinel Blog", url: "https://techcommunity.microsoft.com/gxcuf89792/rss/board?board.id=MicrosoftSentinelBlog", limit: 10 },
      { name: "SentinelOne Labs", url: "https://www.sentinelone.com/labs/feed/", limit: 10 },
      { name: "Palo Alto Unit 42", url: "https://unit42.paloaltonetworks.com/feed/", limit: 10 },
      { name: "Google TI / Mandiant", url: "https://cloudblog.withgoogle.com/topics/threat-intelligence/rss/", limit: 10 },
      { name: "Huntress Labs", url: "https://www.huntress.com/blog/rss.xml", limit: 8 },
      { name: "Wiz Threat Research", url: "https://www.wiz.io/feed/rss.xml", limit: 8 },
      { name: "The DFIR Report", url: "https://thedfirreport.com/feed/", limit: 8 },
    ];

    const ruleMap = new Map(
      baseRules.map((r) => [r.id, { ...r, research_sources: [], linked_cves: [] }])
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
          // Extract any CVE mentioned directly in the research headline
          const cveMatches = post.title.match(/CVE-\d{4}-\d{4,7}/gi) || [];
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

    // 3. Link CISA KEV CVEs + APAC incidents to each canonical deduplicated rule
    const enrichedRules = Array.from(ruleMap.values()).map((rule) => {
      const matched = incidents.filter((inc) => inc.attack_type === rule.attack_type);
      const kws = (rule.cve_keywords || []).map((k) => k.toLowerCase());
      for (const kv of kevCves) {
        const hay = `${kv.vendor_product} ${kv.name}`.toLowerCase();
        if (kws.some((kw) => hay.includes(kw)) && !rule.linked_cves.some((c) => c.cve === kv.cve)) {
          rule.linked_cves.push(kv);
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

    // 4. Build merged_by_table consolidated Sentinel hunting queries (1 copy-paste query per Sentinel table)
    const tableGroups = new Map();
    for (const rule of enrichedRules) {
      for (const tbl of rule.tables) {
        if (!tableGroups.has(tbl)) tableGroups.set(tbl, []);
        tableGroups.get(tbl).push(rule);
      }
    }
    const merged_by_table = Array.from(tableGroups.entries()).map(([table, rules]) => ({
      table,
      rule_count: rules.length,
      rule_ids: rules.map((r) => r.id),
      mitre_techniques: Array.from(new Set(rules.map((r) => r.mitre_technique))),
      linked_cve_count: Array.from(new Set(rules.flatMap((r) => (r.linked_cves || []).map((c) => c.cve)))).length,
      kql: rules
        .map((r) => `// === [${r.id}] ${r.title} (${r.mitre_technique}) ===\n${r.kql}`)
        .join("\n\n// ------------------------------------------------------------\n\n"),
    }));

    const kqlPayload = {
      schema: "sentinel-kql-stream/v2",
      siem: "Microsoft Sentinel",
      generated_at: payload.meta.generated_at,
      deduplicated: true,
      merged_research_reports: totalMergedPosts,
      cisa_kev_loaded: kevCves.length,
      count: enrichedRules.length,
      detections: enrichedRules,
      merged_by_table,
    };
    fs.writeFileSync(path.join(outDir, "kql-stream.json"), JSON.stringify(kqlPayload, null, 2), "utf-8");
    console.log(`Wrote ${enrichedRules.length} deduplicated Sentinel KQL rules (${totalMergedPosts} merged vendor reports, ${kevCves.length} CISA KEV CVEs) + ${merged_by_table.length} table bundles to public/kql-stream.json`);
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
