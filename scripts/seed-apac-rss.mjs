/**
 * Railway / Cron APAC RSS & Ransomware Seed Worker
 * Polls localized APAC Google News RSS, official APAC CERTs (HKCERT, JPCERT/CC, ACSC, iThome TW),
 * and Ransomware.live (filtered to APAC countries), publishing raw articles to Upstash Redis.
 */
import { Redis } from "@upstash/redis";

const LOOKBACK_DAYS = 14;
const APAC_COUNTRIES = new Set(["HK", "SG", "JP", "KR", "TW", "AU", "CN", "MY", "TH", "ID", "VN", "PH", "IN", "NZ"]);

const gnews = (q, hl, gl, ceid) =>
  `https://news.google.com/rss/search?q=${encodeURIComponent(`${q} when:${LOOKBACK_DAYS}d`)}&hl=${hl}&gl=${gl}&ceid=${ceid}`;

const FEEDS = [
  // Hong Kong
  { region: "HK", lang: "zh-HK", name: "Google News HK (ZH)", url: gnews("黑客 OR 勒索軟件 OR 資料外洩 OR 網絡攻擊 OR 私隱公署", "zh-HK", "HK", "HK:zh-Hant") },
  { region: "HK", lang: "en-HK", name: "Google News HK (EN)", url: gnews("Hong Kong cyberattack OR ransomware OR data breach OR PCPD", "en-HK", "HK", "HK:en") },
  { region: "HK", lang: "en-HK", name: "HKCERT Bulletins", url: "https://www.hkcert.org/getrss/security-bulletin" },
  // Singapore & SEA
  { region: "SG", lang: "en-SG", name: "Google News SG (EN)", url: gnews("Singapore cyberattack OR ransomware OR data breach OR PDPC", "en-SG", "SG", "SG:en") },
  { region: "SG", lang: "en-SG", name: "Google News MY/SEA (EN)", url: gnews("Malaysia OR Thailand OR Indonesia cyberattack OR ransomware", "en-MY", "MY", "MY:en") },
  // Taiwan
  { region: "TW", lang: "zh-TW", name: "Google News TW (ZH)", url: gnews("駭客 OR 勒索軟體 OR 個資外洩 OR 資安事件", "zh-TW", "TW", "TW:zh-Hant") },
  { region: "TW", lang: "zh-TW", name: "iThome Taiwan", url: "https://www.ithome.com.tw/rss" },
  // Japan
  { region: "JP", lang: "ja", name: "Google News JP (JA)", url: gnews("サイバー攻撃 OR ランサムウェア OR 情報漏洩", "ja", "JP", "JP:ja") },
  { region: "JP", lang: "en", name: "JPCERT/CC (EN)", url: "https://www.jpcert.or.jp/english/rss/jpcert-en.rdf" },
  { region: "JP", lang: "ja", name: "JPCERT/CC (JA)", url: "https://www.jpcert.or.jp/rss/jpcert.rdf" },
  // South Korea
  { region: "KR", lang: "ko", name: "Google News KR (KO)", url: gnews("해킹 OR 랜섬웨어 OR 개인정보 유출 OR 사이버 공격", "ko", "KR", "KR:ko") },
  // Australia & NZ
  { region: "AU", lang: "en-AU", name: "Google News AU (EN)", url: gnews("Australia cyberattack OR ransomware OR data breach OR ACSC", "en-AU", "AU", "AU:en") },
  { region: "AU", lang: "en-AU", name: "ACSC Alerts", url: "https://www.cyber.gov.au/rss/alerts" },
];

function extractItems(xml, feed) {
  const items = [];
  const matches = xml.matchAll(/<item[^>]*>([\s\S]*?)<\/item>/g);
  for (const m of matches) {
    const block = m[1];
    const title = (block.match(/<title><!\[CDATA\[([\s\S]*?)\]\]><\/title>/)?.[1] || block.match(/<title>([\s\S]*?)<\/title>/)?.[1] || "").trim();
    const url = (block.match(/<link>([\s\S]*?)<\/link>/)?.[1] || "").trim();
    const pub = (block.match(/<pubDate>([\s\S]*?)<\/pubDate>/)?.[1] || block.match(/<dc:date>([\s\S]*?)<\/dc:date>/)?.[1] || "").trim();
    if (title && url) {
      items.push({
        title,
        url,
        source: feed.name,
        region_hint: feed.region,
        language: feed.lang,
        published_at: pub ? new Date(pub).toISOString().slice(0, 10) : new Date().toISOString().slice(0, 10),
      });
    }
  }
  return items.slice(0, 20);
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
      .slice(0, 30)
      .map((v) => ({
        title: `[Ransomware.live] ${v.victim || "Unknown"} claimed by ${v.group || "Unknown"} (${v.country})`,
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
      console.log(`[${feed.region}] ${feed.name}: fetched`);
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
  console.log(`[APAC] Ransomware.live victims matched: ${rwItems.length}`);
  console.log(`Total unique APAC articles collected: ${articles.length}`);

  if (process.env.UPSTASH_REDIS_REST_URL && process.env.UPSTASH_REDIS_REST_TOKEN) {
    const redis = new Redis({
      url: process.env.UPSTASH_REDIS_REST_URL,
      token: process.env.UPSTASH_REDIS_REST_TOKEN,
    });
    await redis.set("apac:raw-articles:latest", {
      fetched_at: new Date().toISOString(),
      count: articles.length,
      articles,
    });
    console.log("Published raw articles to Upstash Redis (apac:raw-articles:latest).");
  }
}

main();
