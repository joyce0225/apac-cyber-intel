#!/usr/bin/env node
/**
 * APAC Cyber Intel — IOCs, Shodan Hunts & Attack Patterns Pipeline
 * Inspired by Forefy Parse-* defend skills & fareedfauzi/offensive-ai-intel.
 *
 * Fetches offensive-ai-intel iocs.yaml + infrastructure.yaml, runs Parse-*
 * extractors (Parse-CVE, Parse-IP, Parse-Domain, Parse-Hash, Parse-MITRE)
 * over public/bootstrap.json (if present), merges with curated APAC & AI
 * security entries, and writes public/ioc-stream.json.
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { loadExperienceMemory, shouldSuppressIoc } from "./lib/experience-memory.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const PUBLIC_DIR = path.join(ROOT, "public");
const BOOTSTRAP_PATH = path.join(PUBLIC_DIR, "bootstrap.json");
const OUTPUT_PATH = path.join(PUBLIC_DIR, "ioc-stream.json");
const EXPERIENCE_PATH = path.join(ROOT, "data", "triage-experience.md");

const IOCS_YAML_URL =
  process.env.IOCS_YAML_URL ||
  "https://raw.githubusercontent.com/fareedfauzi/offensive-ai-intel/main/data/iocs.yaml";
const INFRA_YAML_URL =
  process.env.INFRA_YAML_URL ||
  "https://raw.githubusercontent.com/fareedfauzi/offensive-ai-intel/main/data/infrastructure.yaml";
const PREV_IOC_STREAM_URL =
  process.env.PREV_IOC_STREAM_URL ||
  "https://joyce0225.github.io/apac-cyber-intel/ioc-stream.json";

const BENIGN_DOMAINS = new Set([
  "github.com",
  "raw.githubusercontent.com",
  "microsoft.com",
  "google.com",
  "cisa.gov",
  "bleepingcomputer.com",
  "thehackernews.com",
  "securityweek.com",
  "darkreading.com",
  "krebsonsecurity.com",
  "therecord.media",
  "unit42.paloaltonetworks.com",
  "blog.talosintelligence.com",
  "securelist.com",
  "welivesecurity.com",
  "mandiant.com",
  "crowdstrike.com",
  "sentinelone.com",
  "sophos.com",
  "rapid7.com",
  "tenable.com",
  "cloudflare.com",
  "aws.amazon.com",
  "azure.microsoft.com",
  "forefy.com",
  "shodan.io",
  "censys.com",
  "nist.gov",
  "mitre.org",
  "cve.org",
  "ransomware.live",
  "example.com",
  "news.com",
  "shattered.io",
  "reuters.com",
  "scmp.com",
  "hk01.com",
]);

const EMPTY_FILE_HASHES = new Set([
  "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", // SHA-256("")
  "da39a3ee5e6b4b0d3255bfef95601890afd80709", // SHA-1("")
  "d41d8cd98f00b204e9800998ecf8427e", // MD5("")
]);

function stripQuotes(val) {
  if (typeof val !== "string") return "";
  const t = val.trim();
  if ((t.startsWith('"') && t.endsWith('"')) || (t.startsWith("'") && t.endsWith("'"))) {
    return t.slice(1, -1);
  }
  return t;
}

/**
 * Lightweight parser for flat-plus-one-nested-map YAML lists (iocs.yaml, infrastructure.yaml).
 */
function parseYamlList(text) {
  const items = [];
  let current = null;
  let activeKey = null;
  let nestedMapKey = null;

  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.replace(/\t/g, "  ");
    if (!line.trim() || line.trim().startsWith("#")) continue;

    if (line.startsWith("- ")) {
      if (current) items.push(current);
      current = {};
      nestedMapKey = null;
      activeKey = null;
      const rest = line.slice(2);
      const colonIdx = rest.indexOf(":");
      if (colonIdx > 0) {
        const key = rest.slice(0, colonIdx).trim();
        const val = stripQuotes(rest.slice(colonIdx + 1));
        current[key] = val;
        activeKey = key;
      }
      continue;
    }

    if (!current) continue;

    // 4-space indented nested map property (e.g., network: { asn, name })
    const nestedMatch = line.match(/^    ([a-zA-Z0-9_]+):(.*)$/);
    if (nestedMatch && nestedMapKey) {
      const k = nestedMatch[1];
      const v = stripQuotes(nestedMatch[2]);
      if (typeof current[nestedMapKey] !== "object" || current[nestedMapKey] === null) {
        current[nestedMapKey] = {};
      }
      current[nestedMapKey][k] = v;
      continue;
    }

    // 4-space continuation line for folded scalar (e.g., long query/notes)
    if (line.startsWith("    ") && activeKey && !nestedMapKey) {
      const cont = line.trim();
      if (cont.startsWith("- ")) continue; // ignore nested list items
      current[activeKey] = `${current[activeKey]} ${cont}`.trim();
      continue;
    }

    // 2-space top-level property on current item
    const propMatch = line.match(/^  ([a-zA-Z0-9_]+):(.*)$/);
    if (propMatch) {
      const key = propMatch[1];
      const rawVal = propMatch[2].trim();
      if (rawVal === "" || rawVal === "{}") {
        current[key] = {};
        nestedMapKey = key;
        activeKey = null;
      } else if (rawVal === "[]") {
        current[key] = [];
        nestedMapKey = null;
        activeKey = null;
      } else {
        current[key] = stripQuotes(rawVal);
        nestedMapKey = null;
        activeKey = key;
      }
    }
  }

  if (current) items.push(current);
  return items;
}

function classifyAttackSurface(text) {
  const t = text.toLowerCase();
  if (/(ivanti|fortinet|fortios|fortigate|pan-os|palo alto|citrix|pulse|vpn|firewall|edge)/.test(t)) {
    return "Edge Appliance / VPN";
  }
  if (/(oauth|sso|saml|entra|okta|phish|credential|session|token|llmshare|account takeover|login|mfa)/.test(t)) {
    return "Account Takeover / Identity";
  }
  if (/(jetbrains|cursor|plugin|hugging face|package|npm|pypi|supply chain|repo|github|gitbook|ci\/cd|privacy filter|open-oss)/.test(t)) {
    return "CI/CD & Supply Chain";
  }
  if (/(aws|azure|gcp|cloud|iam|s3|bucket|kubernetes|control plane|service principal)/.test(t)) {
    return "Cloud Control Plane";
  }
  if (/(bec|email|inbox|mailbox|sharepoint|teams|slack|collaboration)/.test(t)) {
    return "Email / Collaboration";
  }
  if (/(artex|cyberstrike|cairn|pentagi|hexstrike|strix|langflow|langserve|ollama|open webui|mcp|llm|agentic|prompt)/.test(t)) {
    return "API / LLM Endpoint";
  }
  if (/(clickfix|infostealer|ransomware|rmm|screenconnect|meshcentral|macos|endpoint|edr|malware|backdoor|trojan)/.test(t)) {
    return "Endpoint / EDR";
  }
  return "API / LLM Endpoint";
}

function classifyMitre(text, surface) {
  const t = text.toLowerCase();
  if (surface === "Edge Appliance / VPN") {
    return {
      mitre_tactics: ["Initial Access", "Persistence"],
      mitre_techniques: ["T1190", "T1505"],
    };
  }
  if (surface === "Account Takeover / Identity") {
    return {
      mitre_tactics: ["Initial Access", "Credential Access"],
      mitre_techniques: ["T1566", "T1528", "T1078"],
    };
  }
  if (surface === "CI/CD & Supply Chain") {
    return {
      mitre_tactics: ["Initial Access", "Execution"],
      mitre_techniques: ["T1195", "T1059"],
    };
  }
  if (surface === "Cloud Control Plane") {
    return {
      mitre_tactics: ["Privilege Escalation", "Persistence"],
      mitre_techniques: ["T1078", "T1098"],
    };
  }
  if (surface === "Email / Collaboration") {
    return {
      mitre_tactics: ["Initial Access", "Collection"],
      mitre_techniques: ["T1566", "T1114"],
    };
  }
  if (/(ransomware|encrypt|extortion)/.test(t)) {
    return {
      mitre_tactics: ["Execution", "Impact"],
      mitre_techniques: ["T1059", "T1486"],
    };
  }
  if (/(rmm|screenconnect|meshcentral|anydesk)/.test(t)) {
    return {
      mitre_tactics: ["Command and Control", "Persistence"],
      mitre_techniques: ["T1219", "T1078"],
    };
  }
  if (/(clickfix|infostealer|lure)/.test(t)) {
    return {
      mitre_tactics: ["Initial Access", "Execution"],
      mitre_techniques: ["T1566", "T1204"],
    };
  }
  return {
    mitre_tactics: ["Command and Control", "Reconnaissance"],
    mitre_techniques: ["T1071", "T1595"],
  };
}

function escapeKql(val) {
  return String(val).replace(/\\/g, "\\\\").replace(/"/g, '\\"');
}

function buildIocKql(type, value) {
  const safe = escapeKql(value);
  switch (type) {
    case "ipv4":
    case "ipv6":
      return `DeviceNetworkEvents\n| where TimeGenerated > ago(30d)\n| where RemoteIP == "${safe}"\n| project TimeGenerated, DeviceName, InitiatingProcessFileName, RemoteIP, RemotePort, ActionType`;
    case "domain":
      return `DnsEvents\n| where TimeGenerated > ago(30d)\n| where Name has "${safe}"\n| project TimeGenerated, Computer, ClientIP, Name, IPAddresses`;
    case "url":
      return `DeviceNetworkEvents\n| where TimeGenerated > ago(30d)\n| where RemoteUrl has "${safe}"\n| project TimeGenerated, DeviceName, InitiatingProcessFileName, RemoteUrl, RemoteIP`;
    case "hash":
      return `DeviceFileEvents\n| where TimeGenerated > ago(30d)\n| where SHA256 == "${safe}" or SHA1 == "${safe}"\n| project TimeGenerated, DeviceName, FileName, FolderPath, InitiatingProcessFileName`;
    case "cve":
      return `CommonSecurityLog\n| where TimeGenerated > ago(30d)\n| where Activity has "${safe}" or AdditionalExtensions has "${safe}"\n| project TimeGenerated, DeviceVendor, SourceIP, DestinationIP, RequestURL, Activity`;
    case "package":
    default:
      return `DeviceProcessEvents\n| where TimeGenerated > ago(30d)\n| where ProcessCommandLine has "${safe}"\n| project TimeGenerated, DeviceName, AccountName, FileName, ProcessCommandLine`;
  }
}

function buildInfraKql(family, tool, query) {
  const q = String(query || "");
  const ports = new Set();
  const titles = new Set();
  const cns = new Set();
  const paths = new Set();
  const bodyTokens = new Set();

  for (const m of q.matchAll(/(?:services\.)?port[:=]\s*(\d{1,5})\b/gi)) {
    const p = Number.parseInt(m[1], 10);
    if (p > 0 && p <= 65535) ports.add(p);
  }
  for (const m of q.matchAll(/(?:http\.title|html_title)[:=]\s*~?"([^"]+)"/gi)) {
    const val = m[1].replace(/^\^/, "").trim();
    if (val) titles.add(val);
  }
  for (const m of q.matchAll(/(?:cn|common_name)[:=]\s*"([^"]+)"/gi)) {
    const val = m[1].trim();
    if (val) cns.add(val);
  }
  for (const m of q.matchAll(/(?:http\.html|http\.component|response\.body)[:=]\s*"([^"]+)"/gi)) {
    const val = m[1].trim();
    if (!val) continue;
    if (val.startsWith("/")) paths.add(val);
    else bodyTokens.add(val);
  }
  for (const m of q.matchAll(/"(\/[A-Za-z0-9._~:/?#[\]@!$&'()*+,;=-]{2,})"/g)) {
    paths.add(m[1]);
  }

  const portList = [...ports];
  const pathList = [...paths];
  const extTokens = [...new Set([...titles, ...cns, ...bodyTokens])];
  const fallbackToken = escapeKql(tool || family || "offensive-ai");

  if (portList.length > 0 && pathList.length === 0 && extTokens.length === 0) {
    const portExpr =
      portList.length === 1 ? `RemotePort == ${portList[0]}` : `RemotePort in (${portList.join(", ")})`;
    return `DeviceNetworkEvents\n| where TimeGenerated > ago(14d)\n| where ${portExpr} or RemoteUrl has "${fallbackToken}"\n| summarize Hits = count(), Devices = dcount(DeviceName) by RemoteIP, RemotePort, RemoteUrl\n| sort by Hits desc`;
  }

  const clauses = [];
  if (portList.length === 1) {
    clauses.push(`DestinationPort == ${portList[0]}`);
  } else if (portList.length > 1) {
    clauses.push(`DestinationPort in (${portList.join(", ")})`);
  }
  if (pathList.length > 0) {
    clauses.push(`RequestURL has_any (${pathList.map((v) => `"${escapeKql(v)}"`).join(", ")})`);
  }
  if (extTokens.length > 0) {
    const quoted = extTokens.map((v) => `"${escapeKql(v)}"`).join(", ");
    clauses.push(`AdditionalExtensions has_any (${quoted})`);
    if (pathList.length === 0) {
      clauses.push(`RequestURL has_any (${quoted})`);
    }
  }
  if (clauses.length === 0) {
    clauses.push(`RequestURL has "${fallbackToken}" or AdditionalExtensions has "${fallbackToken}"`);
  }

  return `CommonSecurityLog\n| where TimeGenerated > ago(14d)\n| where ${clauses.join(" or ")}\n| summarize Hits = count() by SourceIP, DestinationIP, DestinationPort, RequestURL\n| sort by Hits desc`;
}

function isPublicIpv4(ip) {
  const parts = ip.split(".").map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return false;
  const [a, b] = parts;
  if (a === 0 || a === 10 || a === 127) return false;
  if (a === 169 && b === 254) return false;
  if (a === 172 && b >= 16 && b <= 31) return false;
  if (a === 192 && b === 168) return false;
  if (a === 100 && b >= 64 && b <= 127) return false;
  if (a >= 224) return false;
  return true;
}

function extractThreatFamily(item) {
  if (item.campaign) return item.campaign;
  const notes = String(item.notes || "");
  if (/artex/i.test(notes)) return "ARTEX";
  if (/cyberstrike/i.test(notes)) return "CyberStrikeAI";
  if (/cairn/i.test(notes)) return "Cairn";
  if (/pentagi/i.test(notes)) return "PentAGI";
  if (/hexstrike/i.test(notes)) return "HexStrike AI";
  if (/langflow/i.test(notes)) return "Langflow Exploitation";
  if (/clickfix/i.test(notes)) return "ClickFix / Infostealer";
  return "Offensive AI Intel";
}

const PARSE_DEFEND_SKILLS = [
  {
    id: "parse-cve",
    name: "Parse-CVE",
    category: "defend",
    description:
      "Extracts and normalizes CVE identifiers from APAC advisories, CISA KEV alerts, and threat reports.",
    reference: "https://forefy.com/asr?q=Parse-&type=skills&category=defend",
  },
  {
    id: "parse-ip",
    name: "Parse-IP",
    category: "defend",
    description:
      "Extracts public IPv4/IPv6 indicators while filtering private RFC1918 and documentation ranges.",
    reference: "https://forefy.com/asr?q=Parse-&type=skills&category=defend",
  },
  {
    id: "parse-domain",
    name: "Parse-Domain",
    category: "defend",
    description:
      "Parses suspicious domains and lure hosts from incident headlines and campaign telemetry.",
    reference: "https://forefy.com/asr?q=Parse-&type=skills&category=defend",
  },
  {
    id: "parse-hash",
    name: "Parse-Hash",
    category: "defend",
    description:
      "Identifies SHA-256, SHA-1, and MD5 file hashes for endpoint and EDR retro-hunting.",
    reference: "https://forefy.com/asr?q=Parse-&type=skills&category=defend",
  },
  {
    id: "parse-mitre",
    name: "Parse-MITRE",
    category: "defend",
    description:
      "Maps observed ATT&CK technique IDs and TTP indicators to Sentinel detection tables.",
    reference: "https://forefy.com/asr?q=Parse-&type=skills&category=defend",
  },
  {
    id: "parse-security",
    name: "Parse-Security",
    category: "defend",
    description:
      "Screens untrusted AI agent skills, MCP manifests, and workflows for prompt injection or secret exfiltration.",
    reference: "https://forefy.com/asr?q=Parse-&type=skills&category=defend",
  },
];

const CURATED_IOCS = [
  {
    id: "ioc-pkg-open-oss-privacy-filter",
    type: "package",
    value: "open-oss/privacy-filter (Hugging Face)",
    threat_family: "Open-OSS Supply Chain",
    campaign: "Open-OSS Privacy Filter campaign",
    source: "HiddenLayer Research",
    source_url:
      "https://www.hiddenlayer.com/research/malware-found-in-trending-hugging-face-repository-open-oss-privacy-filter",
    confidence: "High",
    first_seen: "2026-12-10",
    attack_surface: "CI/CD & Supply Chain",
    mitre_tactics: ["Initial Access", "Execution"],
    mitre_techniques: ["T1195", "T1059"],
    notes: "Trojanized Hugging Face repository delivering payload via model/utility dependencies.",
    sentinel_kql: buildIocKql("package", "open-oss/privacy-filter"),
  },
  {
    id: "ioc-url-api-eth-fastscan",
    type: "url",
    value: "https://api.eth-fastscan.org/",
    threat_family: "Open-OSS Supply Chain",
    campaign: "Open-OSS Privacy Filter campaign",
    source: "HiddenLayer Research",
    source_url:
      "https://www.hiddenlayer.com/research/malware-found-in-trending-hugging-face-repository-open-oss-privacy-filter",
    confidence: "High",
    first_seen: "2026-12-10",
    attack_surface: "CI/CD & Supply Chain",
    mitre_tactics: ["Command and Control", "Exfiltration"],
    mitre_techniques: ["T1071", "T1041"],
    notes: "Staging and exfiltration URL associated with trojanized ML repositories.",
    sentinel_kql: buildIocKql("url", "api.eth-fastscan.org"),
  },
  {
    id: "ioc-cve-2025-0282",
    type: "cve",
    value: "CVE-2025-0282",
    threat_family: "Ivanti Connect Secure Exploitation",
    campaign: "APAC Edge Appliance Intrusions",
    source: "CISA KEV / APAC CERTs",
    source_url: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
    confidence: "High",
    first_seen: "2025-01-08",
    attack_surface: "Edge Appliance / VPN",
    mitre_tactics: ["Initial Access", "Persistence"],
    mitre_techniques: ["T1190", "T1505"],
    notes: "Actively exploited stack-based buffer overflow in Ivanti Connect Secure appliances across APAC.",
    sentinel_kql: buildIocKql("cve", "CVE-2025-0282"),
  },
  {
    id: "ioc-cve-2024-55591",
    type: "cve",
    value: "CVE-2024-55591",
    threat_family: "Fortinet FortiOS Auth Bypass",
    campaign: "APAC Edge Appliance Intrusions",
    source: "CISA KEV / APAC CERTs",
    source_url: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
    confidence: "High",
    first_seen: "2025-01-14",
    attack_surface: "Edge Appliance / VPN",
    mitre_tactics: ["Initial Access", "Privilege Escalation"],
    mitre_techniques: ["T1190", "T1078"],
    notes: "FortiOS/FortiProxy websocket authentication bypass exploited for super-admin takeover.",
    sentinel_kql: buildIocKql("cve", "CVE-2024-55591"),
  },
  {
    id: "ioc-cve-2025-3248",
    type: "cve",
    value: "CVE-2025-3248",
    threat_family: "Langflow Code Injection",
    campaign: "Exposed AI Orchestrator Exploitation",
    source: "CISA KEV / Offensive AI Intel",
    source_url: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
    confidence: "High",
    first_seen: "2025-05-05",
    attack_surface: "API / LLM Endpoint",
    mitre_tactics: ["Initial Access", "Execution"],
    mitre_techniques: ["T1190", "T1059"],
    notes: "Unauthenticated code execution in Langflow /api/v1/validate/code endpoint.",
    sentinel_kql: buildIocKql("cve", "CVE-2025-3248"),
  },
];

const CURATED_SHODAN_HUNTS = [
  {
    id: "shodan-exposed-ollama-api",
    name: "Unauthenticated Ollama LLM Inference Endpoints",
    platform: "Shodan",
    family: "Exposed LLM Infrastructure",
    tool: "ollama",
    scope: "Exposed self-hosted LLM API",
    signal: "Port 11434 banner & /api/tags response",
    query: 'port:11434 "Ollama is running"',
    censys_query: 'services.port:11434 and services.http.response.body:"Ollama is running"',
    sentinel_kql: `CommonSecurityLog\n| where TimeGenerated > ago(7d)\n| where DestinationPort == 11434 or RequestURL has_any ("/api/generate", "/api/chat", "/api/tags")\n| summarize Requests = count() by SourceIP, DestinationIP, RequestURL\n| sort by Requests desc`,
    attack_surface: "API / LLM Endpoint",
    mitre_tactics: ["Initial Access", "Impact"],
    mitre_techniques: ["T1190", "T1496"],
    reference: "https://forefy.com/asr?q=shodan&type=skills",
    last_verified: "2026-12-10",
    notes: "Finds internet-exposed Ollama servers vulnerable to unauthenticated model abuse and compute hijacking.",
  },
  {
    id: "shodan-exposed-openwebui",
    name: "Exposed Open WebUI & Local AI Portals",
    platform: "Shodan",
    family: "Exposed LLM Infrastructure",
    tool: "open-webui",
    scope: "Exposed AI web portal",
    signal: "HTTP title & API metadata",
    query: 'http.title:"Open WebUI" http.status:200',
    censys_query: 'services.http.response.html_title:"Open WebUI"',
    sentinel_kql: `CommonSecurityLog\n| where TimeGenerated > ago(7d)\n| where RequestURL has_any ("/api/v1/auths/signin", "/ollama/api/")\n| summarize Attempts = count() by SourceIP, DestinationIP, RequestURL`,
    attack_surface: "API / LLM Endpoint",
    mitre_tactics: ["Initial Access", "Credential Access"],
    mitre_techniques: ["T1190", "T1110"],
    reference: "https://forefy.com/asr?q=shodan&type=skills",
    last_verified: "2026-12-10",
    notes: "Surfaces exposed Open WebUI consoles that may allow open signup, API key theft, or SSRF.",
  },
  {
    id: "shodan-exposed-mcp-sse",
    name: "Internet-Exposed MCP SSE / JSON-RPC Servers",
    platform: "Shodan",
    family: "Exposed MCP Servers",
    tool: "mcp",
    scope: "Exposed agent tool server",
    signal: "MCP SSE endpoint & JSON-RPC headers",
    query: 'http.html:"text/event-stream" http.html:"/messages" "mcp"',
    censys_query: 'services.http.response.headers.content_type:"text/event-stream" and services.http.response.body:"mcp"',
    sentinel_kql: `CommonSecurityLog\n| where TimeGenerated > ago(7d)\n| where RequestURL has_any ("/sse", "/mcp", "/messages?session_id=")\n| summarize Calls = count() by SourceIP, DestinationIP, RequestURL`,
    attack_surface: "API / LLM Endpoint",
    mitre_tactics: ["Initial Access", "Execution"],
    mitre_techniques: ["T1190", "T1059"],
    reference: "https://github.com/forefy/.context",
    last_verified: "2026-12-10",
    notes: "Hunts for unauthenticated Model Context Protocol servers exposing internal tools to external callers.",
  },
  {
    id: "shodan-exposed-langserve-langflow",
    name: "Exposed LangServe / Langflow Workflow APIs",
    platform: "Shodan",
    family: "Langflow / LangServe",
    tool: "langflow",
    scope: "Exposed AI orchestrator",
    signal: "HTTP title & Swagger/API paths",
    query: 'http.title:"Langflow" OR http.html:"/api/v1/validate/code" OR http.html:"langserve"',
    censys_query: 'services.http.response.html_title:"Langflow" or services.http.response.body:"langserve"',
    sentinel_kql: `CommonSecurityLog\n| where TimeGenerated > ago(14d)\n| where RequestURL has_any ("/api/v1/validate/code", "/playground", "/invoke")\n| summarize Hits = count() by SourceIP, DestinationIP, RequestURL`,
    attack_surface: "API / LLM Endpoint",
    mitre_tactics: ["Initial Access", "Execution"],
    mitre_techniques: ["T1190", "T1059"],
    reference: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
    last_verified: "2026-12-10",
    notes: "Identifies exposed Langflow/LangServe deployments targeted by automated RCE exploitation.",
  },
  {
    id: "shodan-ivanti-edge-apac",
    name: "Ivanti Connect Secure / Policy Secure Edge Appliances",
    platform: "Shodan",
    family: "Ivanti Edge VPN",
    tool: "ivanti",
    scope: "Exposed SSL VPN gateway",
    signal: "HTTP redirect & /dana-na/ path",
    query: 'http.html:"/dana-na/auth/url_default/welcome.cgi"',
    censys_query: 'services.http.response.body:"/dana-na/auth/url_default/welcome.cgi"',
    sentinel_kql: `CommonSecurityLog\n| where TimeGenerated > ago(14d)\n| where RequestURL has_any ("/dana-na/", "/dana-cached/", "/api/v1/totp/")\n| summarize Requests = count() by SourceIP, DestinationIP, RequestURL\n| sort by Requests desc`,
    attack_surface: "Edge Appliance / VPN",
    mitre_tactics: ["Initial Access", "Persistence"],
    mitre_techniques: ["T1190", "T1505"],
    reference: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
    last_verified: "2026-12-10",
    notes: "Tracks perimeter Ivanti gateways frequently targeted in APAC espionage and ransomware intrusions.",
  },
  {
    id: "shodan-fortinet-panos-edge",
    name: "Fortinet FortiGate & PAN-OS Management Interfaces",
    platform: "Shodan",
    family: "Perimeter Firewall / VPN",
    tool: "fortinet-panos",
    scope: "Exposed firewall management UI",
    signal: "HTTP favicon / GlobalProtect & FortiGate login",
    query: 'http.favicon.hash:945408572 OR http.title:"GlobalProtect Portal"',
    censys_query:
      'services.http.response.html_title:"GlobalProtect Portal" or services.software.product:"FortiOS"',
    sentinel_kql: `CommonSecurityLog\n| where TimeGenerated > ago(14d)\n| where DeviceVendor in~ ("Fortinet", "Palo Alto Networks")\n| where Activity has_any ("auth-fail", "admin-login", "globalprotect")\n| summarize Events = count() by SourceIP, DestinationIP, DeviceVendor, Activity`,
    attack_surface: "Edge Appliance / VPN",
    mitre_tactics: ["Initial Access", "Credential Access"],
    mitre_techniques: ["T1190", "T1078"],
    reference: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
    last_verified: "2026-12-10",
    notes: "Surfaces internet-facing FortiGate and PAN-OS portals requiring urgent patching and management isolation.",
  },
  {
    id: "shodan-rmm-panels-apac",
    name: "Exposed RMM Panels (ScreenConnect / MeshCentral / TacticalRMM)",
    platform: "Shodan",
    family: "RMM Abuse",
    tool: "rmm",
    scope: "Exposed remote management portal",
    signal: "HTTP title & RMM login banners",
    query: 'http.title:"ScreenConnect" OR http.title:"MeshCentral" OR http.title:"Tactical RMM"',
    censys_query:
      'services.http.response.html_title:("ScreenConnect" or "MeshCentral" or "Tactical RMM")',
    sentinel_kql: `DeviceProcessEvents\n| where TimeGenerated > ago(14d)\n| where FileName has_any ("ScreenConnect", "MeshAgent", "tacticalrmm", "AnyDesk", "RustDesk")\n| project TimeGenerated, DeviceName, AccountName, FileName, ProcessCommandLine`,
    attack_surface: "Endpoint / EDR",
    mitre_tactics: ["Command and Control", "Persistence"],
    mitre_techniques: ["T1219", "T1078"],
    reference: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
    last_verified: "2026-12-10",
    notes: "Detects unauthorized or exposed RMM infrastructure commonly leveraged for hands-on-keyboard persistence.",
  },
];

const CURATED_ATTACK_PATTERNS = [
  {
    id: "ap-agentic-recon-exploit",
    name: "Autonomous Agentic Pentest Recon & Rapid Exploitation",
    skill_source: "Forefy Shodan + Parse-IP",
    threat_family: "ARTEX / CyberStrikeAI / Cairn",
    severity: "Critical",
    attack_surface: "API / LLM Endpoint",
    mitre_tactics: ["Reconnaissance", "Initial Access", "Execution"],
    mitre_techniques: ["T1595", "T1190", "T1059"],
    sentinel_tables: ["CommonSecurityLog", "AzureDiagnostics", "DeviceNetworkEvents"],
    ttp_chain: [
      "Automated external service discovery and fingerprinting",
      "Rapid multi-CVE probing against web and API endpoints",
      "Post-exploitation command execution and credential harvesting",
    ],
    description:
      "Tracks high-velocity automated scanning and exploitation originating from offensive agentic frameworks.",
    sentinel_kql: `CommonSecurityLog\n| where TimeGenerated > ago(24h)\n| summarize DistinctPaths = dcount(RequestURL), Requests = count() by SourceIP, DestinationIP, bin(TimeGenerated, 10m)\n| where DistinctPaths > 40 and Requests > 120\n| sort by Requests desc`,
    reference: "https://fareedfauzi.github.io/offensive-ai-intel/",
  },
  {
    id: "ap-oauth-token-ato",
    name: "OAuth Consent Phishing & Cloud Session Token Hijacking",
    skill_source: "Forefy Parse-Domain + Hunt-Auth-Bypass",
    threat_family: "LLMShare / AitM Phishing",
    severity: "Critical",
    attack_surface: "Account Takeover / Identity",
    mitre_tactics: ["Initial Access", "Credential Access", "Persistence"],
    mitre_techniques: ["T1566", "T1528", "T1078"],
    sentinel_tables: ["SigninLogs", "AuditLogs", "OfficeActivity"],
    ttp_chain: [
      "AI-themed lure domain harvests credentials or session cookies",
      "Anomalous sign-in from new ASN/geo replays stolen token",
      "Illicit OAuth app grant or MFA method registration establishes persistence",
    ],
    description:
      "Detects account takeover chains abusing stolen OAuth tokens, AitM proxies, and rogue enterprise app consents.",
    sentinel_kql: `AuditLogs\n| where TimeGenerated > ago(24h)\n| where OperationName in ("Consent to application", "Add OAuth2PermissionGrant", "Add delegated permission grant")\n| extend Actor = tostring(InitiatedBy.user.userPrincipalName)\n| project TimeGenerated, OperationName, Actor, TargetResources`,
    reference: "https://pushsecurity.com/blog/llmshare-malvertising-campaign",
  },
  {
    id: "ap-edge-appliance-ransomware",
    name: "Edge VPN Zero-Day Exploitation to Ransomware Deployment",
    skill_source: "Forefy Parse-CVE + Shodan",
    threat_family: "APAC Ransomware / Edge Intrusions",
    severity: "Critical",
    attack_surface: "Edge Appliance / VPN",
    mitre_tactics: ["Initial Access", "Persistence", "Impact"],
    mitre_techniques: ["T1190", "T1505", "T1486"],
    sentinel_tables: ["CommonSecurityLog", "DeviceProcessEvents", "DeviceFileEvents"],
    ttp_chain: [
      "Exploitation of internet-facing VPN or firewall appliance",
      "Webshell or rogue admin creation on edge device",
      "Lateral movement followed by shadow copy deletion and encryption",
    ],
    description:
      "Correlates perimeter appliance anomalies with downstream endpoint shadow copy deletion and mass file modification.",
    sentinel_kql: `DeviceProcessEvents\n| where TimeGenerated > ago(24h)\n| where FileName in~ ("vssadmin.exe", "wbadmin.exe", "bcdedit.exe")\n| where ProcessCommandLine has_any ("delete shadows", "recoveryenabled no", "delete catalog")\n| project TimeGenerated, DeviceName, AccountName, FileName, ProcessCommandLine`,
    reference: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
  },
  {
    id: "ap-cicd-ai-supply-chain",
    name: "Trojanized AI Package / IDE Plugin & CI/CD Secret Exfiltration",
    skill_source: "Forefy Parse-Security + Parse-Domain",
    threat_family: "Open-OSS / Malicious IDE Plugins",
    severity: "High",
    attack_surface: "CI/CD & Supply Chain",
    mitre_tactics: ["Initial Access", "Execution", "Exfiltration"],
    mitre_techniques: ["T1195", "T1059", "T1041"],
    sentinel_tables: ["DeviceProcessEvents", "DeviceNetworkEvents"],
    ttp_chain: [
      "Developer installs trojanized AI plugin, MCP server, or ML repo",
      "Post-install script reads local cloud tokens and SSH/API keys",
      "Outbound HTTPS POST exfiltrates secrets to attacker domain",
    ],
    description:
      "Hunts for package managers or IDE runtimes spawning shells that access credential files and contact external hosts.",
    sentinel_kql: `DeviceProcessEvents\n| where TimeGenerated > ago(24h)\n| where InitiatingProcessFileName in~ ("node.exe", "python.exe", "python3", "npm", "pip", "code.exe")\n| where ProcessCommandLine has_any (".aws/credentials", ".ssh", "GITHUB_TOKEN", "OPENAI_API_KEY", "curl ", "wget ")\n| project TimeGenerated, DeviceName, AccountName, InitiatingProcessFileName, ProcessCommandLine`,
    reference:
      "https://www.hiddenlayer.com/research/malware-found-in-trending-hugging-face-repository-open-oss-privacy-filter",
  },
  {
    id: "ap-cloud-control-plane-abuse",
    name: "Cloud Control Plane IAM Escalation & Compute Hijacking",
    skill_source: "Forefy Parse-MITRE + Parse-IP",
    threat_family: "Cloud / LLM Compute Hijacking",
    severity: "High",
    attack_surface: "Cloud Control Plane",
    mitre_tactics: ["Privilege Escalation", "Persistence", "Impact"],
    mitre_techniques: ["T1078", "T1098", "T1496"],
    sentinel_tables: ["AzureActivity", "AWSCloudTrail", "AADServicePrincipalSignInLogs"],
    ttp_chain: [
      "Compromised service principal or API key authenticates from unusual IP",
      "Attacker creates backdoor access key or role assignment",
      "Provisioning of GPU/LLM quotas or unauthorized model endpoints",
    ],
    description:
      "Identifies anomalous cloud IAM privilege grants and key creations outside expected administrative baselines.",
    sentinel_kql: `AzureActivity\n| where TimeGenerated > ago(24h)\n| where OperationNameValue has_any ("Microsoft.Authorization/roleAssignments/write", "Microsoft.Compute/virtualMachines/write")\n| where ActivityStatusValue == "Success"\n| project TimeGenerated, Caller, CallerIpAddress, OperationNameValue, ResourceGroup`,
    reference: "https://forefy.com/asr?q=Parse-&type=skills&category=defend",
  },
  {
    id: "ap-clickfix-edr-evasion",
    name: "ClickFix AI-Lure Clipboard Execution & Infostealer Staging",
    skill_source: "Forefy Parse-Hash + Parse-Domain",
    threat_family: "ClickFix / PROMPTSTEAL",
    severity: "High",
    attack_surface: "Endpoint / EDR",
    mitre_tactics: ["Initial Access", "Execution", "Collection"],
    mitre_techniques: ["T1204", "T1059", "T1005"],
    sentinel_tables: ["DeviceProcessEvents", "DeviceNetworkEvents", "DeviceFileEvents"],
    ttp_chain: [
      "User visits spoofed AI documentation page and copies verification command",
      "Shell or LOLBin executes encoded remote payload",
      "Infostealer harvests browser cookies, wallets, and API keys",
    ],
    description:
      "Detects user-triggered command interpreters launched from browsers or Run dialogs fetching remote payloads.",
    sentinel_kql: `DeviceProcessEvents\n| where TimeGenerated > ago(24h)\n| where InitiatingProcessFileName in~ ("explorer.exe", "chrome.exe", "msedge.exe", "Safari")\n| where FileName in~ ("powershell.exe", "mshta.exe", "cmd.exe", "curl", "bash", "osascript")\n| where ProcessCommandLine has_any ("http://", "https://", "-enc", "iwr ", "curl ")\n| project TimeGenerated, DeviceName, AccountName, InitiatingProcessFileName, ProcessCommandLine`,
    reference:
      "https://www.microsoft.com/en-us/security/blog/2026/05/06/clickfix-campaign-uses-fake-macos-utilities-lures-deliver-infostealers/",
  },
  {
    id: "ap-bec-inbox-rule-abuse",
    name: "AI-Assisted BEC Phishing & Stealth Inbox Rule Exfiltration",
    skill_source: "Forefy Parse-Domain + Parse-MITRE",
    threat_family: "AI-Assisted BEC",
    severity: "High",
    attack_surface: "Email / Collaboration",
    mitre_tactics: ["Initial Access", "Collection", "Exfiltration"],
    mitre_techniques: ["T1566", "T1114", "T1048"],
    sentinel_tables: ["EmailEvents", "OfficeActivity", "SigninLogs"],
    ttp_chain: [
      "Localized AI-crafted spearphishing targets finance or executive staff",
      "Compromised mailbox creates hidden forwarding or delete rules",
      "Attacker monitors threads to hijack wire transfers or exfiltrate files",
    ],
    description:
      "Flags suspicious mailbox rule creation and external forwarding shortly after risky sign-in activity.",
    sentinel_kql: `OfficeActivity\n| where TimeGenerated > ago(24h)\n| where Operation in ("New-InboxRule", "Set-InboxRule", "Set-Mailbox")\n| where Parameters has_any ("ForwardTo", "RedirectTo", "MarkAsRead", "DeleteMessage")\n| project TimeGenerated, UserId, ClientIP, Operation, Parameters`,
    reference: "https://forefy.com/asr?q=Parse-&type=skills&category=defend",
  },
];

const RETRYABLE_HTTP_STATUS = new Set([408, 429, 500, 502, 503, 504]);

export async function fetchText(
  url,
  {
    maxAttempts = Number(process.env.IOC_FETCH_MAX_ATTEMPTS || 4),
    baseDelayMs = Number(process.env.IOC_FETCH_RETRY_DELAY_MS || 500),
    timeoutMs = 15000,
  } = {}
) {
  let lastErr;
  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    try {
      const res = await fetch(url, {
        headers: { "User-Agent": "apac-cyber-intel/1.0 (+ioc-extractor)" },
        signal: AbortSignal.timeout(timeoutMs),
      });
      if (res.ok) return await res.text();
      lastErr = new Error(`HTTP ${res.status} for ${url}`);
      if (!RETRYABLE_HTTP_STATUS.has(res.status) || attempt === maxAttempts) {
        lastErr.nonRetryable = true;
        throw lastErr;
      }
    } catch (err) {
      lastErr = err;
      if (err?.nonRetryable || attempt === maxAttempts) throw lastErr;
    }
    const delay = Math.round(baseDelayMs * Math.pow(2, attempt - 1) + Math.random() * Math.min(200, baseDelayMs));
    console.warn(
      `[extract-iocs] Transient fetch error for ${url} (attempt ${attempt}/${maxAttempts}: ${lastErr.message}); retrying in ${delay}ms...`
    );
    await new Promise((r) => setTimeout(r, delay));
  }
  throw lastErr;
}

async function loadCheckpointIocStream() {
  if (fs.existsSync(OUTPUT_PATH)) {
    try {
      const local = JSON.parse(fs.readFileSync(OUTPUT_PATH, "utf8"));
      if (Array.isArray(local?.iocs) && local.iocs.length >= 200) {
        return { source: OUTPUT_PATH, data: local };
      }
    } catch {
      // fall through to remote checkpoint
    }
  }
  if (PREV_IOC_STREAM_URL) {
    try {
      const raw = await fetchText(PREV_IOC_STREAM_URL, { maxAttempts: 3 });
      const remote = JSON.parse(raw);
      if (Array.isArray(remote?.iocs) && remote.iocs.length > 0) {
        return { source: PREV_IOC_STREAM_URL, data: remote };
      }
    } catch (err) {
      console.warn(`[extract-iocs] Warning: checkpoint fallback unavailable: ${err.message}`);
    }
  }
  return null;
}

function runParseSkillsOnBootstrap(bootstrapData) {
  const extractedIocs = [];
  const observedMitre = new Set();

  const records = [];
  if (Array.isArray(bootstrapData?.incidents)) {
    for (const inc of bootstrapData.incidents) {
      records.push({
        text: `${inc.victim || ""} ${inc.attack_type || ""} ${inc.summary || ""}`,
        source: `APAC Bootstrap (${inc.country_region || "APAC"})`,
        source_url: inc.articles?.[0]?.url || "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
        date: inc.reported_date || new Date().toISOString().slice(0, 10),
        family: inc.attack_type || "APAC Incident",
      });
      for (const art of inc.articles || []) {
        records.push({
          text: `${art.title || ""}`,
          source: art.source || "APAC Feed",
          source_url: art.url || "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
          date: (art.published_at || inc.reported_date || new Date().toISOString()).slice(0, 10),
          family: inc.attack_type || "APAC Advisory",
        });
      }
    }
  }

  const cveRe = /\bCVE-\d{4}-\d{4,7}\b/gi;
  const ipRe = /\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b/g;
  const domainRe = /\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:xyz|top|app|io|ru|cn|tk|pw|cc|club|online|site|store|info|org|net|com)\b/gi;
  const hashRe = /\b[a-f0-9]{64}\b|\b[a-f0-9]{40}\b/gi;
  const mitreRe = /\bT1\d{3}\b/g;

  for (const rec of records) {
    const { text, source, source_url, date, family } = rec;
    if (!text) continue;

    const surface = classifyAttackSurface(text);
    const mitre = classifyMitre(text, surface);

    // Parse-MITRE
    for (const m of text.match(mitreRe) || []) {
      observedMitre.add(m.toUpperCase());
    }

    // Parse-CVE
    for (const raw of text.match(cveRe) || []) {
      const cve = raw.toUpperCase();
      extractedIocs.push({
        id: `parse-cve-${cve.toLowerCase()}`,
        type: "cve",
        value: cve,
        threat_family: family,
        source: `${source} [Parse-CVE]`,
        source_url,
        confidence: "High",
        first_seen: date,
        attack_surface: surface,
        mitre_tactics: mitre.mitre_tactics,
        mitre_techniques: mitre.mitre_techniques,
        notes: `Extracted by Parse-CVE from APAC/vendor report: ${text.slice(0, 140)}`,
        sentinel_kql: buildIocKql("cve", cve),
      });
    }

    // Parse-IP
    for (const ip of text.match(ipRe) || []) {
      if (!isPublicIpv4(ip)) continue;
      extractedIocs.push({
        id: `parse-ip-${ip.replace(/\./g, "-")}`,
        type: "ipv4",
        value: ip,
        threat_family: family,
        source: `${source} [Parse-IP]`,
        source_url,
        confidence: "Medium",
        first_seen: date,
        attack_surface: surface,
        mitre_tactics: mitre.mitre_tactics,
        mitre_techniques: mitre.mitre_techniques,
        notes: `Extracted by Parse-IP from APAC/vendor report: ${text.slice(0, 140)}`,
        sentinel_kql: buildIocKql("ipv4", ip),
      });
    }

    // Parse-Domain
    for (const rawDom of text.match(domainRe) || []) {
      const dom = rawDom.toLowerCase();
      if (BENIGN_DOMAINS.has(dom) || [...BENIGN_DOMAINS].some((b) => dom.endsWith(`.${b}`))) {
        continue;
      }
      extractedIocs.push({
        id: `parse-dom-${dom.replace(/[^a-z0-9]/g, "-")}`,
        type: "domain",
        value: dom,
        threat_family: family,
        source: `${source} [Parse-Domain]`,
        source_url,
        confidence: "Medium",
        first_seen: date,
        attack_surface: surface,
        mitre_tactics: mitre.mitre_tactics,
        mitre_techniques: mitre.mitre_techniques,
        notes: `Extracted by Parse-Domain from APAC/vendor report: ${text.slice(0, 140)}`,
        sentinel_kql: buildIocKql("domain", dom),
      });
    }

    // Parse-Hash
    for (const rawHash of text.match(hashRe) || []) {
      const hash = rawHash.toLowerCase();
      if (EMPTY_FILE_HASHES.has(hash)) continue;
      extractedIocs.push({
        id: `parse-hash-${hash.slice(0, 12)}`,
        type: "hash",
        value: hash,
        threat_family: family,
        source: `${source} [Parse-Hash]`,
        source_url,
        confidence: "High",
        first_seen: date,
        attack_surface: surface,
        mitre_tactics: mitre.mitre_tactics,
        mitre_techniques: mitre.mitre_techniques,
        notes: `Extracted by Parse-Hash from APAC/vendor report: ${text.slice(0, 140)}`,
        sentinel_kql: buildIocKql("hash", hash),
      });
    }
  }

  return { extractedIocs, observedMitre: [...observedMitre] };
}

function countBy(arr) {
  const out = {};
  for (const k of arr) out[k] = (out[k] || 0) + 1;
  return out;
}

async function main() {
  const sources = [
    IOCS_YAML_URL,
    INFRA_YAML_URL,
    "https://forefy.com/asr?q=Parse-&type=skills&category=defend",
  ];

  const experience = loadExperienceMemory(EXPERIENCE_PATH);
  const experienceSuppressed = [];
  const iocMap = new Map();
  const addIoc = (entry) => {
    const valLower = String(entry.value).toLowerCase();
    if (entry.type === "hash" && EMPTY_FILE_HASHES.has(valLower)) {
      experienceSuppressed.push({ type: entry.type, value: entry.value, reason: "empty_file_hash" });
      return;
    }
    const expCheck = shouldSuppressIoc(entry, experience);
    if (expCheck.suppressed) {
      experienceSuppressed.push({ type: entry.type, value: entry.value, reason: expCheck.reason });
      return;
    }
    const key = `${entry.type}:${valLower}`;
    if (!iocMap.has(key)) {
      iocMap.set(key, entry);
    }
  };

  // 1. Fetch & parse offensive-ai-intel iocs.yaml
  try {
    const iocsYaml = await fetchText(IOCS_YAML_URL);
    const parsedIocs = parseYamlList(iocsYaml);
    for (const raw of parsedIocs) {
      const value = String(raw.indicator || "").trim();
      if (!value) continue;
      const rawType = String(raw.type || "ipv4").toLowerCase();
      const type = ["ipv4", "ipv6", "domain", "url", "hash", "cve", "package"].includes(rawType)
        ? rawType
        : "domain";
      const threat_family = extractThreatFamily(raw);
      const contextText = `${threat_family} ${raw.campaign || ""} ${raw.notes || ""}`;
      const attack_surface = classifyAttackSurface(contextText);
      const mitre = classifyMitre(contextText, attack_surface);
      const asnStr =
        raw.network && raw.network.asn
          ? `AS${raw.network.asn} ${raw.network.name || ""}`.trim()
          : undefined;

      addIoc({
        id: raw.id || `oai-${type}-${value.replace(/[^a-zA-Z0-9]/g, "-").slice(0, 32)}`,
        type,
        value,
        threat_family,
        ...(raw.campaign ? { campaign: raw.campaign } : {}),
        source: "Offensive AI Intel",
        source_url: raw.reference || "https://fareedfauzi.github.io/offensive-ai-intel/",
        confidence: "High",
        first_seen: raw.first_seen || raw.date_added || new Date().toISOString().slice(0, 10),
        attack_surface,
        mitre_tactics: mitre.mitre_tactics,
        mitre_techniques: mitre.mitre_techniques,
        notes: raw.notes || `${threat_family} indicator from offensive-ai-intel.`,
        ...(asnStr ? { asn: asnStr } : {}),
        sentinel_kql: buildIocKql(type, value),
      });
    }
    console.log(`[extract-iocs] Parsed ${parsedIocs.length} records from iocs.yaml`);
  } catch (err) {
    console.warn(`[extract-iocs] Warning: failed to fetch iocs.yaml: ${err.message}`);
  }

  // 2. Run Parse-* extractors on public/bootstrap.json if present
  let bootstrapMitre = [];
  if (fs.existsSync(BOOTSTRAP_PATH)) {
    try {
      const bootstrap = JSON.parse(fs.readFileSync(BOOTSTRAP_PATH, "utf8"));
      const { extractedIocs, observedMitre } = runParseSkillsOnBootstrap(bootstrap);
      for (const ioc of extractedIocs) addIoc(ioc);
      bootstrapMitre = observedMitre;
      sources.push("public/bootstrap.json (Parse-CVE/IP/Domain/Hash/MITRE)");
      console.log(
        `[extract-iocs] Parse-* extracted ${extractedIocs.length} indicators & ${observedMitre.length} MITRE IDs from bootstrap.json`
      );
    } catch (err) {
      console.warn(`[extract-iocs] Warning: failed to parse bootstrap.json: ${err.message}`);
    }
  } else {
    console.log("[extract-iocs] public/bootstrap.json not found; skipping bootstrap Parse-* pass");
  }

  // 3. Merge curated IOCs (CVEs, packages, URLs, hashes)
  for (const curated of CURATED_IOCS) {
    addIoc(curated);
  }

  // 4. Fetch & parse offensive-ai-intel infrastructure.yaml + merge curated Shodan hunts
  const huntMap = new Map();
  const addHunt = (h) => {
    const key = `${h.platform}:${h.query.toLowerCase().trim()}`;
    if (!huntMap.has(key)) huntMap.set(key, h);
  };

  for (const h of CURATED_SHODAN_HUNTS) {
    addHunt(h);
  }

  try {
    const infraYaml = await fetchText(INFRA_YAML_URL);
    const parsedInfra = parseYamlList(infraYaml);
    for (const raw of parsedInfra) {
      if (!raw.query) continue;
      const contextText = `${raw.name || ""} ${raw.family || ""} ${raw.tool || ""} ${raw.notes || ""}`;
      const attack_surface = classifyAttackSurface(contextText);
      const mitre = classifyMitre(contextText, attack_surface);
      const validPlatforms = ["Shodan", "Censys", "FOFA", "urlscan", "ZoomEye", "Netlas"];
      const platform = validPlatforms.includes(raw.platform) ? raw.platform : "Shodan";

      addHunt({
        id: raw.id || `infra-${huntMap.size + 1}`,
        name: raw.name || `${raw.family || "Offensive AI"} Exposure`,
        platform,
        family: raw.family || "Offensive AI",
        ...(raw.tool ? { tool: raw.tool } : {}),
        scope: raw.scope || "exposed software",
        signal: raw.signal || "HTTP metadata",
        query: raw.query,
        sentinel_kql: buildInfraKql(raw.family, raw.tool, raw.query),
        attack_surface,
        mitre_tactics: mitre.mitre_tactics,
        mitre_techniques: mitre.mitre_techniques,
        reference: raw.reference || "https://fareedfauzi.github.io/offensive-ai-intel/",
        last_verified: raw.last_verified || new Date().toISOString().slice(0, 10),
        notes: raw.notes || `Infrastructure hunt for ${raw.family || "offensive AI"} deployments.`,
      });
    }
    console.log(`[extract-iocs] Parsed ${parsedInfra.length} hunts from infrastructure.yaml`);
  } catch (err) {
    console.warn(`[extract-iocs] Warning: failed to fetch infrastructure.yaml: ${err.message}`);
  }

  // 5. Ingest live Abuse.ch Feodo Tracker active botnet C2 IPs (free, high-signal, no API key)
  try {
    const feodoRes = await fetch("https://feodotracker.abuse.ch/downloads/ipblocklist.json", {
      headers: { "User-Agent": "apac-cyber-intel-ioc/0.1" },
    });
    if (feodoRes.ok) {
      const feodoData = await feodoRes.json();
      if (Array.isArray(feodoData)) {
        sources.push("https://feodotracker.abuse.ch/downloads/ipblocklist.json");
        let addedFeodo = 0;
        for (const item of feodoData.slice(0, 80)) {
          const ip = String(item.ip_address || "").trim();
          const key = `ipv4:${ip.toLowerCase()}`;
          if (!ip || iocMap.has(key)) continue;
          const malware = String(item.malware || "Botnet C2").trim();
          addIoc({
            id: `feodo-${++addedFeodo}`,
            type: "ipv4",
            value: ip,
            threat_family: malware,
            source: "Abuse.ch Feodo Tracker",
            source_url: "https://feodotracker.abuse.ch/blocklist/",
            confidence: "High",
            first_seen: String(item.first_seen || new Date().toISOString()).slice(0, 10),
            attack_surface: "Endpoint / EDR",
            mitre_tactics: ["Command and Control", "Execution"],
            mitre_techniques: ["T1071.001", "T1095"],
            notes: `Active ${malware} C2 server (port ${item.port || "?"}, status: ${item.status || "online"}, AS${item.as_number || "?"} ${item.as_name || ""}).`,
            sentinel_kql: buildIocKql("ipv4", ip),
          });
        }
        console.log(`[extract-iocs] Ingested ${addedFeodo} live C2 IPs from Abuse.ch Feodo Tracker`);
      }
    }
  } catch (err) {
    console.warn(`[extract-iocs] Warning: Feodo Tracker fetch failed: ${err.message}`);
  }

  // 6. Ingest live IPsum Level 4+ high-confidence attacker IPs (updated daily, verified HTTP 200)
  try {
    const ipRes = await fetch("https://raw.githubusercontent.com/stamparm/ipsum/master/levels/4.txt", {
      headers: { "User-Agent": "apac-cyber-intel-ioc/0.1" },
    });
    if (ipRes.ok) {
      const text = await ipRes.text();
      sources.push("https://raw.githubusercontent.com/stamparm/ipsum/master/levels/4.txt");
      let addedIpsum = 0;
      const today = new Date().toISOString().slice(0, 10);
      for (const line of text.split(/\r?\n/)) {
        const ip = line.trim();
        if (!ip || ip.startsWith("#") || !/^\d{1,3}(?:\.\d{1,3}){3}$/.test(ip)) continue;
        const key = `ipv4:${ip.toLowerCase()}`;
        if (iocMap.has(key)) continue;
        addIoc({
          id: `ipsum-${++addedIpsum}`,
          type: "ipv4",
          value: ip,
          threat_family: "IPsum L4+ Active Attacker",
          source: "IPsum Threat Feed (4+ Blacklists)",
          source_url: "https://github.com/stamparm/ipsum",
          confidence: "High",
          first_seen: today,
          attack_surface: "Edge Appliance / VPN",
          mitre_tactics: ["Initial Access", "Command and Control"],
          mitre_techniques: ["T1190", "T1071"],
          notes: "High-confidence malicious IP observed across 4+ independent threat blacklists (IPsum Level 4).",
          sentinel_kql: buildIocKql("ipv4", ip),
        });
        if (addedIpsum >= 60) break;
      }
      console.log(`[extract-iocs] Ingested ${addedIpsum} live attacker IPs from IPsum Level 4.`);
    }
  } catch (err) {
    console.warn(`[extract-iocs] Warning: IPsum fetch failed: ${err.message}`);
  }

  // 7. Ingest latest 25 actively exploited CISA KEV CVEs directly into IOC blocklist
  try {
    const kevRes = await fetch("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", {
      headers: { "User-Agent": "apac-cyber-intel-ioc/0.1" },
    });
    if (kevRes.ok) {
      const kevJson = await kevRes.json();
      const vulns = Array.isArray(kevJson?.vulnerabilities) ? kevJson.vulnerabilities : [];
      vulns.sort((a, b) => (b.dateAdded || "").localeCompare(a.dateAdded || ""));
      sources.push("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json");
      let addedKev = 0;
      for (const v of vulns.slice(0, 25)) {
        const cve = String(v.cveID || "").toUpperCase();
        const key = `cve:${cve.toLowerCase()}`;
        if (!cve || iocMap.has(key)) continue;
        const vp = `${v.vendorProject || ""} ${v.product || ""}`.trim();
        iocMap.set(key, {
          id: `kev-${++addedKev}`,
          type: "cve",
          value: cve,
          threat_family: vp || "CISA KEV",
          source: "CISA KEV Catalog",
          source_url: `https://nvd.nist.gov/vuln/detail/${cve}`,
          confidence: "High",
          first_seen: v.dateAdded || new Date().toISOString().slice(0, 10),
          attack_surface: /vpn|firewall|gateway|fortinet|ivanti|citrix|palo alto|cisco/i.test(vp)
            ? "Edge Appliance / VPN"
            : /azure|aws|cloud|entra|exchange|sharepoint/i.test(vp)
            ? "Cloud Control Plane"
            : "Endpoint / EDR",
          mitre_tactics: ["Initial Access", "Execution"],
          mitre_techniques: ["T1190", "T1068"],
          notes: `${v.vulnerabilityName || cve}${v.knownRansomwareCampaignUse === "Known" ? " [KNOWN RANSOMWARE USE]" : ""}`,
          sentinel_kql: buildIocKql("cve", cve),
        });
      }
      console.log(`[extract-iocs] Ingested ${addedKev} latest CISA KEV CVEs into IOC stream.`);
    }
  } catch (err) {
    console.warn(`[extract-iocs] Warning: CISA KEV IOC fetch failed: ${err.message}`);
  }

  const iocs = [...iocMap.values()];
  const shodan_hunts = [...huntMap.values()];
  const attack_patterns = CURATED_ATTACK_PATTERNS.map((ap) => {
    if (bootstrapMitre.length > 0 && ap.id === "ap-edge-appliance-ransomware") {
      return {
        ...ap,
        mitre_techniques: [...new Set([...ap.mitre_techniques, ...bootstrapMitre.slice(0, 2)])].slice(0, 3),
      };
    }
    return ap;
  });

  const payload = {
    schema: "apac-ioc-shodan-stream/v1",
    generated_at: new Date().toISOString(),
    sources,
    counts: {
      total_iocs: iocs.length,
      iocs_by_type: countBy(iocs.map((i) => i.type)),
      shodan_hunts: shodan_hunts.length,
      attack_patterns: attack_patterns.length,
      suppressed_by_experience: experienceSuppressed.length,
      attack_surfaces: countBy([
        ...iocs.map((i) => i.attack_surface),
        ...shodan_hunts.map((h) => h.attack_surface),
        ...attack_patterns.map((p) => p.attack_surface),
      ]),
    },
    experience_memory: {
      source: "data/triage-experience.md",
      active_entries: experience.stats.total_entries,
      suppressed_count: experienceSuppressed.length,
      suppressed_sample: experienceSuppressed.slice(0, 15),
    },
    parse_skills: PARSE_DEFEND_SKILLS,
    iocs,
    shodan_hunts,
    attack_patterns,
  };

  fs.mkdirSync(PUBLIC_DIR, { recursive: true });
  fs.writeFileSync(OUTPUT_PATH, JSON.stringify(payload, null, 2) + "\n", "utf8");

  const sizeKb = (Buffer.byteLength(JSON.stringify(payload)) / 1024).toFixed(1);
  console.log(
    `[extract-iocs] Wrote ${OUTPUT_PATH} (${sizeKb} KB): ${iocs.length} IOCs, ${shodan_hunts.length} Shodan/Infra hunts, ${attack_patterns.length} Attack Patterns`
  );
  console.log("[extract-iocs] IOC breakdown:", JSON.stringify(payload.counts.iocs_by_type));
  console.log("[extract-iocs] Attack surfaces:", JSON.stringify(payload.counts.attack_surfaces));
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch((err) => {
    console.error("[extract-iocs] Fatal error:", err);
    process.exit(1);
  });
}
