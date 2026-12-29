/**
 * Generates an RSS 2.0 threat-intelligence feed at `public/feed.xml`
 * from `public/bootstrap.json`, `public/kql-stream.json`, and `public/ioc-stream.json`.
 * Published via GitHub Pages at:
 *   https://joyce0225.github.io/apac-cyber-intel/feed.xml
 * Compatible with Cloudflare Cloudforce One Threat Signals & standard RSS readers.
 */
import fs from "node:fs";
import path from "node:path";

const PUBLIC_DIR = path.resolve("public");
const SITE_URL = "https://joyce0225.github.io/apac-cyber-intel/";
const FEED_URL = `${SITE_URL}feed.xml`;
const MAX_ITEMS = 100;

function readJson(filename) {
  const full = path.join(PUBLIC_DIR, filename);
  if (!fs.existsSync(full)) return null;
  return JSON.parse(fs.readFileSync(full, "utf8"));
}

function escapeXml(raw) {
  return String(raw ?? "")
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

function toRfc2822(input) {
  const d = input ? new Date(input) : new Date();
  if (Number.isNaN(d.getTime())) return new Date().toUTCString();
  return d.toUTCString();
}

function toEpoch(input) {
  const d = input ? new Date(input) : new Date(0);
  return Number.isNaN(d.getTime()) ? 0 : d.getTime();
}

function buildItems() {
  const items = [];
  const seenGuids = new Set();

  const pushItem = (item) => {
    if (!item.guid || seenGuids.has(item.guid)) return;
    seenGuids.add(item.guid);
    items.push(item);
  };

  // 1. APAC Cyber Incidents (bootstrap.json)
  const bootstrap = readJson("bootstrap.json");
  const incidents = Array.isArray(bootstrap?.incidents) ? bootstrap.incidents : [];
  for (const inc of incidents) {
    const primaryArticle = Array.isArray(inc.articles) ? inc.articles[0] : null;
    const link = primaryArticle?.url || `${SITE_URL}#incident-${encodeURIComponent(inc.id || "")}`;
    const pubDateRaw = primaryArticle?.published_at || inc.reported_date || bootstrap?.meta?.generated_at;
    const categories = [
      "APAC Cyber Incident",
      inc.country_region,
      inc.sector,
      inc.attack_type,
      inc.attack_surface,
      inc.mitre_tactic,
      inc.mitre_technique,
      inc.severity ? `Severity:${inc.severity}` : null,
    ].filter(Boolean);

    const descParts = [
      inc.summary || inc.victim,
      `Region: ${inc.country_region || "APAC"} | Sector: ${inc.sector || "Multi-Sector"} | Severity: ${inc.severity || "Medium"}`,
      `Attack Type: ${inc.attack_type || "Unknown"} | Surface: ${inc.attack_surface || "Unknown"}`,
      inc.mitre_technique ? `MITRE ATT&CK: ${inc.mitre_tactic || ""} (${inc.mitre_technique})` : "",
      primaryArticle?.source ? `Source: ${primaryArticle.source}` : "",
    ].filter(Boolean);

    pushItem({
      guid: `apac-incident:${inc.id}`,
      title: `[${inc.country_region || "APAC"}][${inc.severity || "Medium"}] ${inc.victim || inc.id}`,
      link,
      description: descParts.join("\n"),
      pubDate: toRfc2822(pubDateRaw),
      epoch: toEpoch(pubDateRaw),
      categories,
    });
  }

  // 2. High-confidence Threat IOCs (ioc-stream.json)
  const iocStream = readJson("ioc-stream.json");
  const iocs = Array.isArray(iocStream?.iocs) ? iocStream.iocs : [];
  const topIocs = iocs
    .filter((i) => i && i.value && (i.confidence === "High" || i.threat_family))
    .slice(0, 25);
  for (const ioc of topIocs) {
    const pubDateRaw = ioc.first_seen || iocStream?.generated_at;
    const categories = [
      "Threat IOC",
      ioc.type,
      ioc.threat_family,
      ioc.attack_surface,
      ...(Array.isArray(ioc.mitre_techniques) ? ioc.mitre_techniques : []),
    ].filter(Boolean);

    const descParts = [
      `IOC (${ioc.type}): ${ioc.value}`,
      `Threat Family: ${ioc.threat_family || "Unattributed"} | Confidence: ${ioc.confidence || "Medium"}`,
      ioc.asn ? `ASN: ${ioc.asn}` : "",
      ioc.notes || "",
      ioc.sentinel_kql ? `Sentinel KQL:\n${ioc.sentinel_kql}` : "",
    ].filter(Boolean);

    pushItem({
      guid: `apac-ioc:${ioc.id || `${ioc.type}:${ioc.value}`}`,
      title: `[IOC][${ioc.threat_family || ioc.type}] ${ioc.value}`,
      link: ioc.source_url || `${SITE_URL}#iocs`,
      description: descParts.join("\n"),
      pubDate: toRfc2822(pubDateRaw),
      epoch: toEpoch(pubDateRaw),
      categories,
    });
  }

  // 3. New / High-Severity Sentinel KQL Detections (kql-stream.json)
  const kqlStream = readJson("kql-stream.json");
  const detections = Array.isArray(kqlStream?.detections) ? kqlStream.detections : [];
  const newIds = new Set(Array.isArray(kqlStream?.new_rule_ids) ? kqlStream.new_rule_ids : []);
  const topRules = detections
    .filter((r) => r && (newIds.has(r.id) || r.severity === "High" || r.severity === "Critical"))
    .slice(0, 20);
  for (const rule of topRules) {
    const pubDateRaw = rule.published_at || rule.updated_at || kqlStream?.generated_at;
    const categories = [
      "Sentinel KQL",
      rule.attack_type,
      rule.attack_surface,
      rule.mitre_tactic,
      rule.mitre_technique,
      ...(Array.isArray(rule.tables) ? rule.tables : []),
    ].filter(Boolean);

    const descParts = [
      rule.description || rule.title,
      `Platform: ${rule.platform || "Microsoft Sentinel"} | Severity: ${rule.severity || "Medium"}`,
      rule.mitre_technique ? `MITRE ATT&CK: ${rule.mitre_tactic || ""} (${rule.mitre_technique})` : "",
      Array.isArray(rule.tables) && rule.tables.length ? `Tables: ${rule.tables.join(", ")}` : "",
    ].filter(Boolean);

    pushItem({
      guid: `apac-kql:${rule.id}`,
      title: `[KQL][${rule.severity || "High"}] ${rule.title || rule.id}`,
      link: rule.source_url || `${SITE_URL}#kql-${encodeURIComponent(rule.id || "")}`,
      description: descParts.join("\n"),
      pubDate: toRfc2822(pubDateRaw),
      epoch: toEpoch(pubDateRaw),
      categories,
    });
  }

  items.sort((a, b) => b.epoch - a.epoch);
  return items.slice(0, MAX_ITEMS);
}

function renderRss(items) {
  const nowRfc = new Date().toUTCString();
  const itemsXml = items
    .map((item) => {
      const catXml = item.categories
        .map((c) => `      <category>${escapeXml(c)}</category>`)
        .join("\n");
      return [
        "    <item>",
        `      <title>${escapeXml(item.title)}</title>`,
        `      <link>${escapeXml(item.link)}</link>`,
        `      <guid isPermaLink="false">${escapeXml(item.guid)}</guid>`,
        `      <pubDate>${escapeXml(item.pubDate)}</pubDate>`,
        `      <description>${escapeXml(item.description)}</description>`,
        catXml,
        "    </item>",
      ]
        .filter(Boolean)
        .join("\n");
    })
    .join("\n");

  return `<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:atom="http://www.w3.org/2005/Atom">
  <channel>
    <title>APAC Cyber Intel — Threat Signals, IOCs &amp; Sentinel KQL</title>
    <link>${escapeXml(SITE_URL)}</link>
    <atom:link href="${escapeXml(FEED_URL)}" rel="self" type="application/rss+xml" />
    <description>Live Hong Kong and APAC cyber incidents, high-confidence threat infrastructure IOCs, and verified Microsoft Sentinel KQL detections.</description>
    <language>en-us</language>
    <lastBuildDate>${escapeXml(nowRfc)}</lastBuildDate>
    <ttl>30</ttl>
${itemsXml}
  </channel>
</rss>
`;
}

const items = buildItems();
const xml = renderRss(items);
fs.mkdirSync(PUBLIC_DIR, { recursive: true });
const outPath = path.join(PUBLIC_DIR, "feed.xml");
fs.writeFileSync(outPath, xml, "utf8");
console.log(`[seed:feed] Generated ${outPath} with ${items.length} items (${xml.length} bytes)`);
