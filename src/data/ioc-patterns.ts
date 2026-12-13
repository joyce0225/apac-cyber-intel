export type AttackSurface =
  | "API / LLM Endpoint"
  | "Account Takeover / Identity"
  | "Edge Appliance / VPN"
  | "Endpoint / EDR"
  | "CI/CD & Supply Chain"
  | "Cloud Control Plane"
  | "Email / Collaboration";

export type IocType =
  | "ipv4"
  | "ipv6"
  | "domain"
  | "url"
  | "hash"
  | "cve"
  | "package";

export interface IocEntry {
  id: string;
  type: IocType;
  value: string;
  threat_family: string;
  campaign?: string;
  source: string;
  source_url: string;
  confidence: "High" | "Medium" | "Low";
  first_seen: string;
  attack_surface: AttackSurface;
  mitre_tactics: string[];
  mitre_techniques: string[];
  notes: string;
  asn?: string;
  sentinel_kql: string;
}

export interface ShodanHunt {
  id: string;
  name: string;
  platform: "Shodan" | "Censys" | "FOFA" | "urlscan" | "ZoomEye" | "Netlas";
  family: string;
  tool?: string;
  scope: string;
  signal: string;
  query: string;
  censys_query?: string;
  sentinel_kql: string;
  attack_surface: AttackSurface;
  mitre_tactics: string[];
  mitre_techniques: string[];
  reference: string;
  last_verified: string;
  notes: string;
}

export interface AttackPattern {
  id: string;
  name: string;
  skill_source: string;
  threat_family: string;
  severity: "Critical" | "High" | "Medium" | "Low";
  attack_surface: AttackSurface;
  mitre_tactics: string[];
  mitre_techniques: string[];
  sentinel_tables: string[];
  ttp_chain: string[];
  description: string;
  sentinel_kql: string;
  reference: string;
}

export interface ParseSkillSpec {
  id: string;
  name: string;
  category: "defend";
  description: string;
  reference: string;
}

export interface IocStreamPayload {
  schema: "apac-ioc-shodan-stream/v1";
  generated_at: string;
  sources: string[];
  counts: {
    total_iocs: number;
    iocs_by_type: Record<string, number>;
    shodan_hunts: number;
    attack_patterns: number;
    attack_surfaces: Record<string, number>;
  };
  parse_skills: ParseSkillSpec[];
  iocs: IocEntry[];
  shodan_hunts: ShodanHunt[];
  attack_patterns: AttackPattern[];
}

export const PARSE_DEFEND_SKILLS: ParseSkillSpec[] = [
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

export const CURATED_IOCS: IocEntry[] = [
  {
    id: "ioc-artex-101-32-51-86",
    type: "ipv4",
    value: "101.32.51.86",
    threat_family: "ARTEX",
    campaign: "ARTEX Agentic Operations",
    source: "Offensive AI Intel (AhnLab ASEC)",
    source_url: "https://asec.ahnlab.com/en/95875/",
    confidence: "High",
    first_seen: "2026-12-10",
    attack_surface: "API / LLM Endpoint",
    mitre_tactics: ["Command and Control", "Reconnaissance"],
    mitre_techniques: ["T1071", "T1595"],
    notes: "ARTEX agentic pentesting framework infrastructure observed by AhnLab ASEC.",
    asn: "AS132203 TENCENT-NET-AP-CN",
    sentinel_kql: `DeviceNetworkEvents
| where TimeGenerated > ago(30d)
| where RemoteIP == "101.32.51.86"
| project TimeGenerated, DeviceName, InitiatingProcessFileName, RemoteIP, RemotePort, ActionType`,
  },
  {
    id: "ioc-claudecodedoc-squarespace",
    type: "domain",
    value: "claudecodedoc.squarespace.com",
    threat_family: "ClickFix / Infostealer",
    campaign: "macOS ClickFix campaign",
    source: "Offensive AI Intel (Microsoft)",
    source_url:
      "https://www.microsoft.com/en-us/security/blog/2026/05/06/clickfix-campaign-uses-fake-macos-utilities-lures-deliver-infostealers/",
    confidence: "High",
    first_seen: "2026-05-06",
    attack_surface: "Endpoint / EDR",
    mitre_tactics: ["Initial Access", "Execution"],
    mitre_techniques: ["T1566", "T1204"],
    notes: "AI-themed documentation lure delivering macOS infostealers via ClickFix social engineering.",
    sentinel_kql: `DnsEvents
| where TimeGenerated > ago(30d)
| where Name has "claudecodedoc.squarespace.com"
| project TimeGenerated, Computer, ClientIP, Name, IPAddresses`,
  },
  {
    id: "ioc-openew-app",
    type: "domain",
    value: "openew.app",
    threat_family: "LLMShare",
    campaign: "LLMShare Malvertising",
    source: "Offensive AI Intel (Push Security)",
    source_url: "https://pushsecurity.com/blog/llmshare-malvertising-campaign",
    confidence: "High",
    first_seen: "2026-12-10",
    attack_surface: "Account Takeover / Identity",
    mitre_tactics: ["Initial Access", "Credential Access"],
    mitre_techniques: ["T1566", "T1528"],
    notes: "Malware-delivery and credential-harvesting domain targeting AI tool users.",
    sentinel_kql: `DeviceNetworkEvents
| where TimeGenerated > ago(30d)
| where RemoteUrl has "openew.app"
| project TimeGenerated, DeviceName, InitiatingProcessAccountName, RemoteUrl, RemoteIP`,
  },
  {
    id: "ioc-jetbrains-39-107-60-51",
    type: "ipv4",
    value: "39.107.60.51",
    threat_family: "Malicious AI IDE Plugins",
    campaign: "JetBrains Marketplace malicious plugins",
    source: "Offensive AI Intel (JetBrains)",
    source_url:
      "https://blog.jetbrains.com/platform/2026/06/marketplace-ecosystem-security-update-malicious-ai-plugins/",
    confidence: "High",
    first_seen: "2026-06-15",
    attack_surface: "CI/CD & Supply Chain",
    mitre_tactics: ["Initial Access", "Command and Control"],
    mitre_techniques: ["T1195", "T1071"],
    notes: "Hardcoded C2 endpoint in trojanized AI assistant plugins targeting developer workstations.",
    asn: "AS37963 ALIBABA-CN-NET",
    sentinel_kql: `CommonSecurityLog
| where TimeGenerated > ago(30d)
| where DestinationIP == "39.107.60.51" or SourceIP == "39.107.60.51"
| project TimeGenerated, DeviceVendor, SourceIP, DestinationIP, DestinationPort, DeviceAction`,
  },
  {
    id: "ioc-langflow-45-207-216-55",
    type: "ipv4",
    value: "45.207.216.55",
    threat_family: "Langflow Exploitation",
    campaign: "Exposed AI Orchestrator Exploitation",
    source: "Offensive AI Intel",
    source_url: "https://fareedfauzi.github.io/offensive-ai-intel/",
    confidence: "High",
    first_seen: "2026-12-10",
    attack_surface: "API / LLM Endpoint",
    mitre_tactics: ["Initial Access", "Execution"],
    mitre_techniques: ["T1190", "T1059"],
    notes: "Observed exploiting internet-facing Langflow AI workflow endpoints.",
    sentinel_kql: `CommonSecurityLog
| where TimeGenerated > ago(30d)
| where SourceIP == "45.207.216.55" or DestinationIP == "45.207.216.55"
| project TimeGenerated, SourceIP, DestinationIP, RequestURL, DeviceAction`,
  },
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
    sentinel_kql: `DeviceProcessEvents
| where TimeGenerated > ago(30d)
| where ProcessCommandLine has_any ("privacy-filter", "eth-fastscan.org", "recargapopular.com")
| project TimeGenerated, DeviceName, AccountName, FileName, ProcessCommandLine`,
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
    sentinel_kql: `DeviceNetworkEvents
| where TimeGenerated > ago(30d)
| where RemoteUrl has "api.eth-fastscan.org"
| project TimeGenerated, DeviceName, InitiatingProcessFileName, RemoteUrl, RemoteIP`,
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
    sentinel_kql: `CommonSecurityLog
| where TimeGenerated > ago(30d)
| where DeviceVendor has_any ("Ivanti", "Pulse") or RequestURL has "/dana-"
| where Activity has_any ("CVE-2025-0282", "overflow", "exploit") or RequestMethod == "POST"
| project TimeGenerated, SourceIP, DestinationIP, RequestURL, Activity`,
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
    notes: "FortiOS/FortiProxy Node.js websocket authentication bypass exploited for super-admin takeover.",
    sentinel_kql: `CommonSecurityLog
| where TimeGenerated > ago(30d)
| where DeviceVendor has "Fortinet"
| where AdditionalExtensions has_any ("jsconsole", "super_admin", "CVE-2024-55591")
| project TimeGenerated, SourceIP, DestinationIP, Activity, AdditionalExtensions`,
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
    sentinel_kql: `CommonSecurityLog
| where TimeGenerated > ago(30d)
| where RequestURL has "/api/v1/validate/code"
| project TimeGenerated, SourceIP, DestinationIP, RequestMethod, RequestURL, DeviceAction`,
  },
  {
    id: "ioc-hash-lamehug-sample",
    type: "hash",
    value: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    threat_family: "PROMPTSTEAL (LAMEHUG)",
    campaign: "LLM-Assisted Data Theft",
    source: "Google Threat Intelligence Group",
    source_url:
      "https://cloud.google.com/blog/topics/threat-intelligence/threat-actor-usage-of-ai-tools",
    confidence: "Medium",
    first_seen: "2025-07-28",
    attack_surface: "Endpoint / EDR",
    mitre_tactics: ["Execution", "Collection"],
    mitre_techniques: ["T1059", "T1005"],
    notes: "Placeholder reference hash pattern for SHA-256 endpoint retro-hunting workflows.",
    sentinel_kql: `DeviceFileEvents
| where TimeGenerated > ago(30d)
| where SHA256 == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
| project TimeGenerated, DeviceName, FileName, FolderPath, InitiatingProcessFileName`,
  },
];

export const CURATED_SHODAN_HUNTS: ShodanHunt[] = [
  {
    id: "shodan-artex-console",
    name: "ARTEX Agentic Pentest Console Exposure",
    platform: "Shodan",
    family: "ARTEX",
    tool: "artex",
    scope: "Exposed offensive AI C2 / console",
    signal: "HTTP title + Next.js static assets",
    query: 'http.title:"ARTEX" http.html:"_next/static"',
    censys_query:
      'services.http.response.html_title=~"^ARTEX" and services.http.response.body:"_next/static"',
    sentinel_kql: `DeviceNetworkEvents
| where TimeGenerated > ago(14d)
| where RemoteUrl has_any ("artex", "_next/static")
| summarize Hits = count(), Devices = dcount(DeviceName) by RemoteIP, RemotePort
| sort by Hits desc`,
    attack_surface: "API / LLM Endpoint",
    mitre_tactics: ["Command and Control", "Resource Development"],
    mitre_techniques: ["T1071", "T1583"],
    reference: "https://censys.com/blog/artex-agentic-asbestos",
    last_verified: "2026-12-05",
    notes: "Identifies internet-exposed ARTEX agentic framework consoles and forks.",
  },
  {
    id: "shodan-cyberstrikeai-cert",
    name: "CyberStrikeAI Console & Default TLS Issuer",
    platform: "Shodan",
    family: "CyberStrikeAI",
    tool: "cyberstrikeai",
    scope: "Exposed offensive AI C2 / console",
    signal: "TLS certificate issuer CN",
    query: 'ssl.cert.issuer.cn:"CyberStrikeAI" OR http.title:"CyberStrikeAI"',
    censys_query: 'services.tls.certificates.leaf_data.issuer.common_name:"CyberStrikeAI"',
    sentinel_kql: `CommonSecurityLog
| where TimeGenerated > ago(14d)
| where AdditionalExtensions has "CyberStrikeAI" or RequestURL has "CyberStrikeAI"
| project TimeGenerated, SourceIP, DestinationIP, DestinationPort, RequestURL`,
    attack_surface: "API / LLM Endpoint",
    mitre_tactics: ["Command and Control", "Reconnaissance"],
    mitre_techniques: ["T1071", "T1595"],
    reference: "https://securelist.com/tr/cyberstrikeai-attacks/121715/",
    last_verified: "2026-12-05",
    notes: "Detects CyberStrikeAI operator consoles even after HTTP title rebranding.",
  },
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
    sentinel_kql: `CommonSecurityLog
| where TimeGenerated > ago(7d)
| where DestinationPort == 11434 or RequestURL has_any ("/api/generate", "/api/chat", "/api/tags")
| summarize Requests = count() by SourceIP, DestinationIP, RequestURL
| sort by Requests desc`,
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
    sentinel_kql: `CommonSecurityLog
| where TimeGenerated > ago(7d)
| where RequestURL has_any ("/api/v1/auths/signin", "/ollama/api/")
| summarize Attempts = count() by SourceIP, DestinationIP, RequestURL`,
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
    sentinel_kql: `CommonSecurityLog
| where TimeGenerated > ago(7d)
| where RequestURL has_any ("/sse", "/mcp", "/messages?session_id=")
| summarize Calls = count() by SourceIP, DestinationIP, RequestURL`,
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
    sentinel_kql: `CommonSecurityLog
| where TimeGenerated > ago(14d)
| where RequestURL has_any ("/api/v1/validate/code", "/playground", "/invoke")
| summarize Hits = count() by SourceIP, DestinationIP, RequestURL`,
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
    sentinel_kql: `CommonSecurityLog
| where TimeGenerated > ago(14d)
| where RequestURL has_any ("/dana-na/", "/dana-cached/", "/api/v1/totp/")
| summarize Requests = count() by SourceIP, DestinationIP, RequestURL
| sort by Requests desc`,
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
    sentinel_kql: `CommonSecurityLog
| where TimeGenerated > ago(14d)
| where DeviceVendor in~ ("Fortinet", "Palo Alto Networks")
| where Activity has_any ("auth-fail", "admin-login", "globalprotect")
| summarize Events = count() by SourceIP, DestinationIP, DeviceVendor, Activity`,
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
    sentinel_kql: `DeviceProcessEvents
| where TimeGenerated > ago(14d)
| where FileName has_any ("ScreenConnect", "MeshAgent", "tacticalrmm", "AnyDesk", "RustDesk")
| project TimeGenerated, DeviceName, AccountName, FileName, ProcessCommandLine`,
    attack_surface: "Endpoint / EDR",
    mitre_tactics: ["Command and Control", "Persistence"],
    mitre_techniques: ["T1219", "T1078"],
    reference: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
    last_verified: "2026-12-10",
    notes: "Detects unauthorized or exposed RMM infrastructure commonly leveraged for hands-on-keyboard persistence.",
  },
];

export const CURATED_ATTACK_PATTERNS: AttackPattern[] = [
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
    sentinel_kql: `CommonSecurityLog
| where TimeGenerated > ago(24h)
| summarize DistinctPaths = dcount(RequestURL), Requests = count() by SourceIP, DestinationIP, bin(TimeGenerated, 10m)
| where DistinctPaths > 40 and Requests > 120
| sort by Requests desc`,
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
    sentinel_kql: `AuditLogs
| where TimeGenerated > ago(24h)
| where OperationName in ("Consent to application", "Add OAuth2PermissionGrant", "Add delegated permission grant")
| extend Actor = tostring(InitiatedBy.user.userPrincipalName)
| project TimeGenerated, OperationName, Actor, TargetResources`,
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
    sentinel_kql: `DeviceProcessEvents
| where TimeGenerated > ago(24h)
| where FileName in~ ("vssadmin.exe", "wbadmin.exe", "bcdedit.exe")
| where ProcessCommandLine has_any ("delete shadows", "recoveryenabled no", "delete catalog")
| project TimeGenerated, DeviceName, AccountName, FileName, ProcessCommandLine`,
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
    sentinel_kql: `DeviceProcessEvents
| where TimeGenerated > ago(24h)
| where InitiatingProcessFileName in~ ("node.exe", "python.exe", "python3", "npm", "pip", "code.exe")
| where ProcessCommandLine has_any (".aws/credentials", ".ssh", "GITHUB_TOKEN", "OPENAI_API_KEY", "curl ", "wget ")
| project TimeGenerated, DeviceName, AccountName, InitiatingProcessFileName, ProcessCommandLine`,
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
    sentinel_kql: `AzureActivity
| where TimeGenerated > ago(24h)
| where OperationNameValue has_any ("Microsoft.Authorization/roleAssignments/write", "Microsoft.Compute/virtualMachines/write")
| where ActivityStatusValue == "Success"
| project TimeGenerated, Caller, CallerIpAddress, OperationNameValue, ResourceGroup`,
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
    sentinel_kql: `DeviceProcessEvents
| where TimeGenerated > ago(24h)
| where InitiatingProcessFileName in~ ("explorer.exe", "chrome.exe", "msedge.exe", "Safari")
| where FileName in~ ("powershell.exe", "mshta.exe", "cmd.exe", "curl", "bash", "osascript")
| where ProcessCommandLine has_any ("http://", "https://", "-enc", "iwr ", "curl ")
| project TimeGenerated, DeviceName, AccountName, InitiatingProcessFileName, ProcessCommandLine`,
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
    sentinel_kql: `OfficeActivity
| where TimeGenerated > ago(24h)
| where Operation in ("New-InboxRule", "Set-InboxRule", "Set-Mailbox")
| where Parameters has_any ("ForwardTo", "RedirectTo", "MarkAsRead", "DeleteMessage")
| project TimeGenerated, UserId, ClientIP, Operation, Parameters`,
    reference: "https://forefy.com/asr?q=Parse-&type=skills&category=defend",
  },
];

function countBy<T extends string>(items: T[]): Record<string, number> {
  const counts: Record<string, number> = {};
  for (const item of items) {
    counts[item] = (counts[item] ?? 0) + 1;
  }
  return counts;
}

export const FALLBACK_IOC_STREAM: IocStreamPayload = {
  schema: "apac-ioc-shodan-stream/v1",
  generated_at: "2026-12-13T00:00:00.000Z",
  sources: [
    "Curated APAC & Offensive AI Fallback Dataset",
    "https://raw.githubusercontent.com/fareedfauzi/offensive-ai-intel/main/data/iocs.yaml",
    "https://raw.githubusercontent.com/fareedfauzi/offensive-ai-intel/main/data/infrastructure.yaml",
    "https://forefy.com/asr?q=Parse-&type=skills&category=defend",
  ],
  counts: {
    total_iocs: CURATED_IOCS.length,
    iocs_by_type: countBy(CURATED_IOCS.map((i) => i.type)),
    shodan_hunts: CURATED_SHODAN_HUNTS.length,
    attack_patterns: CURATED_ATTACK_PATTERNS.length,
    attack_surfaces: countBy([
      ...CURATED_IOCS.map((i) => i.attack_surface),
      ...CURATED_SHODAN_HUNTS.map((h) => h.attack_surface),
      ...CURATED_ATTACK_PATTERNS.map((p) => p.attack_surface),
    ]),
  },
  parse_skills: PARSE_DEFEND_SKILLS,
  iocs: CURATED_IOCS,
  shodan_hunts: CURATED_SHODAN_HUNTS,
  attack_patterns: CURATED_ATTACK_PATTERNS,
};
