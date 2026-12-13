export interface LinkedIncidentRef {
  id: string;
  victim: string;
  country_region: string;
  reported_date: string;
  source: string;
  url: string;
}

export interface ResearchSourceRef {
  vendor: string;
  title: string;
  url: string;
  published_at: string;
  category: string;
}

export interface LinkedCveRef {
  cve: string;
  vendor_product: string;
  name: string;
  date_added: string;
  source: "CISA KEV" | "Observed Feed";
  epss_score?: number;
  ransomware_use?: boolean;
}

export interface KqlDetection {
  id: string;
  title: string;
  attack_type: string;
  category: string;
  platform?: string;
  family?: string;
  attack_surface?: string;
  severity: "Critical" | "High" | "Medium" | "Low";
  mitre_tactic: string;
  mitre_technique: string;
  tables: string[];
  query_frequency: string;
  query_period: string;
  source_name?: string;
  source_url?: string;
  description: string;
  vuln_rationale: string;
  cve_keywords: string[];
  kql: string;
  linked_incident_ids?: string[];
  linked_regions?: string[];
  linked_incidents?: LinkedIncidentRef[];
  research_sources?: ResearchSourceRef[];
  linked_cves?: LinkedCveRef[];
  is_new?: boolean;
  first_seen_at?: string;
}

export const SENTINEL_KQL_DETECTIONS: KqlDetection[] = [
  {
    id: "APAC-KQL-001",
    title: "Ransomware Shadow Copy Deletion & Mass File Encryption",
    attack_type: "Ransomware / Extortion",
    category: "Endpoint Protection & Security",
    severity: "Critical",
    mitre_tactic: "Impact",
    mitre_technique: "T1490 / T1486",
    tables: ["DeviceProcessEvents", "DeviceFileEvents"],
    query_frequency: "15m",
    query_period: "1h",
    source_name: "APAC Cyber Intel",
    description:
      "Detects volume shadow copy deletion (vssadmin/wmic/wbadmin/bcdedit) correlated with rapid file rename/encryption bursts on endpoints.",
    vuln_rationale:
      "Catches final-stage ransomware impact following initial access via widespread VPN/edge RCEs (Ivanti, Fortinet, PAN-OS, Citrix) or compromised RMM/RDP credentials.",
    cve_keywords: ["ransomware", "vpn", "fortinet", "ivanti", "citrix", "esxi", "veeam"],
    kql: `// Microsoft Sentinel — Ransomware Shadow Copy Deletion + Mass Rename Burst
let ShadowDelete = DeviceProcessEvents
| where TimeGenerated > ago(1h)
| where FileName in~ ("vssadmin.exe", "wmic.exe", "wbadmin.exe", "bcdedit.exe", "powershell.exe")
| where ProcessCommandLine has_any ("delete shadows", "shadowcopy delete", "delete catalog", "recoveryenabled no", "Win32_ShadowCopy")
| project DeleteTime = TimeGenerated, DeviceId, DeviceName, AccountName, FileName, ProcessCommandLine;
let MassRename = DeviceFileEvents
| where TimeGenerated > ago(1h)
| where ActionType in ("FileRenamed", "FileModified")
| summarize FileOps = count(), DistinctExt = dcount(tostring(split(FileName, ".")[-1])) by DeviceId, bin(TimeGenerated, 5m)
| where FileOps > 80;
ShadowDelete
| join kind=leftouter MassRename on DeviceId
| project DeleteTime, DeviceName, AccountName, FileName, ProcessCommandLine, FileOps, DistinctExt
| sort by DeleteTime desc`,
  },
  {
    id: "APAC-KQL-002",
    title: "Anomalous Bulk Data Exfiltration to Cloud / External IPs",
    attack_type: "Data Breach / Exfiltration",
    category: "Threat Hunting",
    severity: "Critical",
    mitre_tactic: "Exfiltration",
    mitre_technique: "T1048 / T1567",
    tables: ["OfficeActivity", "DeviceNetworkEvents"],
    query_frequency: "1h",
    query_period: "24h",
    source_name: "APAC Cyber Intel",
    description:
      "Hunts for mass SharePoint/OneDrive file downloads or large outbound transfers preceding extortion or data-leak incidents.",
    vuln_rationale:
      "Detects post-exploitation data staging and bulk exfiltration after SQLi, file-transfer CVEs (MOVEit, Cleo, GoAnywhere), or compromised M365 tokens.",
    cve_keywords: ["moveit", "cleo", "sharepoint", "file transfer", "sql injection", "exfiltration"],
    kql: `// Microsoft Sentinel — Mass SharePoint/OneDrive Download Spike (Data Exfiltration)
OfficeActivity
| where TimeGenerated > ago(24h)
| where Operation in ("FileDownloaded", "FileSyncDownloadedFull", "FileAccessed")
| summarize DownloadCount = count(), DistinctFiles = dcount(OfficeObjectId), SampleFiles = make_set(SourceFileName, 5)
    by UserId, ClientIP, bin(TimeGenerated, 1h)
| where DownloadCount > 150
| sort by DownloadCount desc`,
  },
  {
    id: "APAC-KQL-003",
    title: "AI-Assisted BEC / Deepfake Executive Impersonation & Inbox Rule Abuse",
    attack_type: "AI-Assisted / Deepfake Fraud",
    category: "AI Security",
    severity: "High",
    mitre_tactic: "Initial Access / Collection",
    mitre_technique: "T1566 / T1114.003",
    tables: ["OfficeActivity", "SigninLogs"],
    query_frequency: "30m",
    query_period: "6h",
    source_name: "APAC Cyber Intel",
    description:
      "Detects suspicious Exchange inbox forwarding/hiding rules (common in HK/APAC BEC and deepfake-assisted wire fraud) created after account takeover.",
    vuln_rationale:
      "Catches mailbox persistence and financial-email interception used alongside AI voice/video deepfake scams and stolen session cookies.",
    cve_keywords: ["exchange", "outlook", "office", "m365", "phish", "bec"],
    kql: `// Microsoft Sentinel — BEC / Executive Fraud Inbox Rule Creation
OfficeActivity
| where TimeGenerated > ago(6h)
| where Operation in~ ("New-InboxRule", "Set-InboxRule", "Enable-InboxRule", "Set-Mailbox")
| where Parameters has_any ("ForwardTo", "RedirectTo", "DeleteMessage", "MarkAsRead", "MoveToFolder", "RSS", "Invoice", "Wire", "Payment")
| project TimeGenerated, UserId, ClientIP, Operation, Parameters
| sort by TimeGenerated desc`,
  },
  {
    id: "APAC-KQL-004",
    title: "Phishing / AiTM Token Theft — Multi-Country Session Replay & Device Code Abuse",
    attack_type: "Phishing / BEC",
    category: "Cloud Security",
    severity: "High",
    mitre_tactic: "Credential Access",
    mitre_technique: "T1556 / T1528",
    tables: ["SigninLogs"],
    query_frequency: "15m",
    query_period: "6h",
    source_name: "Elastic Security Labs + APAC Cyber Intel",
    source_url: "https://www.elastic.co/security-labs/blog/entra-id-oauth-phishing-detection",
    description:
      "Merged SigninLogs hunt: identifies Adversary-in-the-Middle (AiTM) multi-country token replay AND Entra ID Device Code phishing flows in a single query.",
    vuln_rationale:
      "Directly detects MFA-bypassing AiTM reverse-proxy phishing and OAuth Device Code abuse (Elastic Security Labs) targeting Entra ID tenants.",
    cve_keywords: ["entra", "oauth", "azure", "identity", "sso", "okta", "authentication bypass"],
    kql: `// Microsoft Sentinel — Merged SigninLogs Hunt (AiTM Multi-Country Replay + Device Code Phishing)
let MultiCountry = SigninLogs
| where TimeGenerated > ago(4h)
| where ResultType == 0
| extend Country = tostring(LocationDetails.countryOrRegion)
| where isnotempty(Country)
| summarize Countries = make_set(Country), IPs = make_set(IPAddress), Apps = make_set(AppDisplayName), SignIns = count()
    by UserPrincipalName, bin(TimeGenerated, 30m)
| where array_length(Countries) > 1
| project TimeGenerated, UserPrincipalName, Detection = "AiTM Multi-Country Replay", Detail = strcat(tostring(Countries), " | ", tostring(IPs));
let DeviceCode = SigninLogs
| where TimeGenerated > ago(6h)
| where AuthenticationProtocol =~ "deviceCode" and ResultType == 0
| project TimeGenerated, UserPrincipalName, Detection = "Entra Device Code Phishing", Detail = strcat(AppDisplayName, " | ", IPAddress, " | ", UserAgent);
union MultiCountry, DeviceCode
| sort by TimeGenerated desc`,
  },
  {
    id: "ELASTIC-KQL-005",
    title: "Entra ID OAuth Phishing — Illicit App Consent Grant (Mail/Files/Offline Access)",
    attack_type: "Phishing / BEC",
    category: "Threat Hunting",
    severity: "Critical",
    mitre_tactic: "Initial Access / Credential Access",
    mitre_technique: "T1528",
    tables: ["AuditLogs"],
    query_frequency: "15m",
    query_period: "6h",
    source_name: "Elastic Security Labs (Translated to Sentinel KQL)",
    source_url: "https://www.elastic.co/security-labs/blog/entra-id-oauth-phishing-detection",
    description:
      "Translated from Elastic Security Labs: detects users consenting to unverified/multi-tenant OAuth apps requesting high-risk Graph scopes (Mail.Read, Files.ReadWrite, offline_access).",
    vuln_rationale:
      "Catches persistent, password-independent cloud mailbox & SharePoint access via illicit OAuth consent grants even when MFA is enforced.",
    cve_keywords: ["oauth", "entra", "consent", "graph", "microsoft", "cloud"],
    kql: `// Microsoft Sentinel — Entra ID OAuth Phishing / Illicit Consent Grant
AuditLogs
| where TimeGenerated > ago(6h)
| where OperationName in~ ("Consent to application", "Add OAuth2PermissionGrant", "Add delegated permission grant")
| where Result == "success"
| mv-expand TargetResources
| mv-expand ModifiedProps = TargetResources.modifiedProperties
| extend PropName = tostring(ModifiedProps.displayName), NewVal = tostring(ModifiedProps.newValue)
| where PropName has_any ("ConsentAction.Permissions", "DelegatedPermissionGrant.Scope", "TargetId.ServicePrincipalNames")
| where NewVal has_any ("Mail.Read", "Mail.ReadWrite", "Mail.Send", "Files.ReadWrite", "offline_access", "User.Read.All")
| extend Actor = tostring(InitiatedBy.user.userPrincipalName), ActorIP = tostring(InitiatedBy.user.ipAddress), AppName = tostring(TargetResources.displayName)
| project TimeGenerated, OperationName, Actor, ActorIP, AppName, PropName, NewVal
| sort by TimeGenerated desc`,
  },
  {
    id: "APAC-KQL-006",
    title: "Public-Facing Web / Edge Appliance RCE Exploitation (Webshell & Shell Spawn)",
    attack_type: "Vulnerability Exploitation",
    category: "Detection Engineering",
    severity: "Critical",
    mitre_tactic: "Initial Access / Persistence",
    mitre_technique: "T1190 / T1505.003",
    tables: ["DeviceProcessEvents"],
    query_frequency: "15m",
    query_period: "1h",
    source_name: "APAC Cyber Intel",
    description:
      "Detects web server or edge appliance processes (IIS, Nginx, Apache, Tomcat, Java, Node, PHP) spawning interactive shells or downloaders.",
    vuln_rationale:
      "Primary post-exploitation detector for widespread internet-facing RCE CVEs (Confluence, SharePoint, Exchange, Apache, Tomcat, PHP, Next.js, Ivanti, PAN-OS).",
    cve_keywords: ["rce", "remote code execution", "command injection", "apache", "tomcat", "iis", "nginx", "php", "confluence", "sharepoint", "next.js", "struts"],
    kql: `// Microsoft Sentinel — Web Server / Edge Process Spawning Shell (CVE RCE Exploitation)
DeviceProcessEvents
| where TimeGenerated > ago(1h)
| where InitiatingProcessFileName in~ ("w3wp.exe", "httpd", "nginx", "apache2", "tomcat", "java.exe", "node.exe", "php-cgi.exe")
| where FileName in~ ("cmd.exe", "powershell.exe", "pwsh.exe", "sh", "bash", "curl", "wget", "certutil.exe", "whoami.exe")
| project TimeGenerated, DeviceName, InitiatingProcessFileName, FileName, ProcessCommandLine, AccountName
| sort by TimeGenerated desc`,
  },
  {
    id: "APAC-KQL-007",
    title: "Supply Chain / CI-CD & Build Tool Outbound C2 Connection",
    attack_type: "Supply Chain",
    category: "Threat Intelligence",
    severity: "Critical",
    mitre_tactic: "Initial Access / Execution",
    mitre_technique: "T1195.002",
    tables: ["DeviceNetworkEvents"],
    query_frequency: "1h",
    query_period: "12h",
    source_name: "APAC Cyber Intel",
    description:
      "Hunts for build/package-manager processes (npm, pip, msbuild, gradle, node, python) initiating outbound connections to non-standard ports on public IPs.",
    vuln_rationale:
      "Catches poisoned npm/PyPI packages, compromised CI/CD runners, and malicious post-install scripts phoning home to attacker C2 infrastructure.",
    cve_keywords: ["supply chain", "npm", "pypi", "github", "gitlab", "jenkins", "teamcity", "ci/cd"],
    kql: `// Microsoft Sentinel — Build Tool Outbound Connection to Rare External Port
DeviceNetworkEvents
| where TimeGenerated > ago(12h)
| where InitiatingProcessFileName in~ ("node.exe", "npm", "python.exe", "python3", "pip", "msbuild.exe", "java.exe")
| where RemoteIPType == "Public"
| where RemotePort !in (80, 443, 53)
| project TimeGenerated, DeviceName, InitiatingProcessFileName, InitiatingProcessCommandLine, RemoteIP, RemotePort, RemoteUrl
| sort by TimeGenerated desc`,
  },
  {
    id: "APAC-KQL-008",
    title: "Platform Internals — BYOVD Vulnerable Kernel Driver Load & EDR Tampering",
    attack_type: "Vulnerability Exploitation",
    category: "Platform Internals",
    severity: "Critical",
    mitre_tactic: "Defense Evasion / Privilege Escalation",
    mitre_technique: "T1068 / T1562.001",
    tables: ["DeviceProcessEvents", "DeviceEvents"],
    query_frequency: "15m",
    query_period: "6h",
    source_name: "Elastic Threat Command (Translated to Sentinel KQL)",
    description:
      "Detects suspicious kernel driver loads from user-writable paths (Temp/Users/ProgramData) or sc.exe create type= kernel used in BYOVD EDR-killer attacks.",
    vuln_rationale:
      "Catches exploitation of Windows kernel & third-party signed driver LPE CVEs (CLFS, Win32k, BYOVD) used by ransomware groups to blind EDR before encryption.",
    cve_keywords: ["kernel", "driver", "privilege escalation", "clfs", "win32k", "windows", "edr"],
    kql: `// Microsoft Sentinel — BYOVD Kernel Driver Creation / Load from Non-System Path
DeviceProcessEvents
| where TimeGenerated > ago(6h)
| where FileName in~ ("sc.exe", "pnputil.exe", "drvinst.exe", "bcdedit.exe")
| where ProcessCommandLine has_any ("type= kernel", "type=kernel", ".sys", "/add-driver", "testsigning")
| where ProcessCommandLine has_any ("\\\\Users\\\\", "\\\\Temp\\\\", "\\\\ProgramData\\\\", "\\\\Public\\\\", "testsigning")
| project TimeGenerated, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
| sort by TimeGenerated desc`,
  },
  {
    id: "APAC-KQL-009",
    title: "Malware & Post-Exploitation — LSASS Dumping, Unauthorized RMM & Temp Execution",
    attack_type: "Data Breach / Exfiltration",
    category: "Malware Analysis",
    severity: "Critical",
    mitre_tactic: "Credential Access / Command and Control",
    mitre_technique: "T1003.001 / T1219",
    tables: ["DeviceProcessEvents"],
    query_frequency: "15m",
    query_period: "6h",
    source_name: "APAC Cyber Intel + Multi-Vendor Research",
    description:
      "Consolidated endpoint post-exploitation hunt: catches LSASS memory dumping (comsvcs/procdump/mimikatz) and unauthorized RMM/tunneling binaries (AnyDesk, RustDesk, ngrok, cloudflared).",
    vuln_rationale:
      "Catches the two most common hands-on-keyboard post-exploitation steps immediately after any initial-access CVE: harvesting domain creds from LSASS and installing persistent RMM tunnels.",
    cve_keywords: ["credential", "lsass", "rmm", "tunnel", "malware", "stealer", "trojan", "backdoor"],
    kql: `// Microsoft Sentinel — Consolidated Post-Exploitation Hunt (LSASS Dump + Unauthorized RMM/Tunnels)
DeviceProcessEvents
| where TimeGenerated > ago(6h)
| extend Detection = case(
    ProcessCommandLine has_any ("comsvcs.dll", "MiniDump", "sekurlsa", "lsass.dmp", "procdump", "nanodump"), "LSASS Credential Dump",
    FileName in~ ("anydesk.exe", "rustdesk.exe", "screenconnect.clientservice.exe", "meshagent.exe", "ngrok.exe", "cloudflared.exe"), "Unauthorized RMM / Tunnel",
    ""
)
| where isnotempty(Detection)
| project TimeGenerated, Detection, DeviceName, AccountName, FileName, FolderPath, ProcessCommandLine, InitiatingProcessFileName
| sort by TimeGenerated desc`,
  },
  {
    id: "APAC-KQL-010",
    title: "AI Security & Automation — Unauthorized AI Agent / MCP Secret Access",
    attack_type: "AI-Assisted / Deepfake Fraud",
    category: "AI & Automation",
    severity: "High",
    mitre_tactic: "Execution / Exfiltration",
    mitre_technique: "T1059 / T1567",
    tables: ["DeviceProcessEvents"],
    query_frequency: "30m",
    query_period: "6h",
    source_name: "APAC Cyber Intel / AI Security",
    description:
      "Hunts for local AI agent / MCP server runtimes spawning unexpected shells or reading credentials (.env, .aws, id_rsa) via curl/powershell.",
    vuln_rationale:
      "Detects indirect prompt injection, malicious MCP tool definitions, and AI-framework RCE CVEs (LangChain, Ollama, OpenWebUI, agentic runtimes).",
    cve_keywords: ["ai", "llm", "mcp", "ollama", "langchain", "prompt", "agent", "mlflow", "ray"],
    kql: `// Microsoft Sentinel — AI Agent / MCP Runtime Accessing Secrets or Spawning Shell
DeviceProcessEvents
| where TimeGenerated > ago(6h)
| where InitiatingProcessCommandLine has_any ("mcp", "langchain", "autogpt", "ollama", "openclaw", "claude")
| where ProcessCommandLine has_any (".env", ".aws/credentials", "id_rsa", "curl ", "Invoke-WebRequest", "nc ", "base64")
| project TimeGenerated, DeviceName, AccountName, InitiatingProcessFileName, InitiatingProcessCommandLine, FileName, ProcessCommandLine
| sort by TimeGenerated desc`,
  },
  {
    id: "APAC-KQL-011",
    title: "Cloud & Edge — Azure Key Vault Secret Enumeration & WAF DDoS Burst",
    attack_type: "DDoS",
    category: "Cloud Security",
    severity: "High",
    mitre_tactic: "Credential Access / Impact",
    mitre_technique: "T1555.006 / T1498",
    tables: ["AzureDiagnostics"],
    query_frequency: "15m",
    query_period: "6h",
    source_name: "Elastic Cloud Security + APAC Cyber Intel",
    description:
      "Consolidated AzureDiagnostics hunt: catches Key Vault mass secret enumeration AND edge WAF/FrontDoor DDoS bursts.",
    vuln_rationale:
      "Detects cloud secret harvesting after SSRF/metadata CVEs or stolen Managed Identities, plus volumetric HTTP floods on Azure edge gateways.",
    cve_keywords: ["azure", "cloud", "ssrf", "key vault", "ddos", "waf", "firewall", "gateway"],
    kql: `// Microsoft Sentinel — Consolidated AzureDiagnostics (Key Vault Enumeration + Edge WAF DDoS)
let KeyVaultEnum = AzureDiagnostics
| where TimeGenerated > ago(6h) and ResourceProvider == "MICROSOFT.KEYVAULT"
| where OperationName in ("SecretGet", "SecretList", "KeyGet", "CertificateGet")
| summarize Ops = count(), Targets = make_set(Resource, 5) by CallerIPAddress, Actor = identity_claim_upn_s, bin(TimeGenerated, 15m)
| where Ops > 25
| project TimeGenerated, Detection = "Key Vault Secret Enumeration", Actor, SourceIP = CallerIPAddress, Ops, Targets;
let WafBurst = AzureDiagnostics
| where TimeGenerated > ago(1h) and Category in ("ApplicationGatewayAccessLog", "FrontDoorAccessLog", "AzureFirewallApplicationRule")
| summarize Ops = count(), ErrorReqs = countif(toint(httpStatus_d) >= 500 or toint(httpStatus_d) == 429) by bin(TimeGenerated, 5m), host_s
| where Ops > 5000 and (todouble(ErrorReqs) / todouble(Ops)) > 0.25
| project TimeGenerated, Detection = "Edge WAF DDoS Burst", Actor = host_s, SourceIP = "Multiple", Ops, Targets = pack_array(host_s);
union KeyVaultEnum, WafBurst
| sort by TimeGenerated desc`,
  },
  {
    id: "APAC-KQL-012",
    title: "SOC / Defense Evasion — Security Event Log Clearing (EventID 1102 / wevtutil)",
    attack_type: "Cyber Incident",
    category: "SOC",
    severity: "Critical",
    mitre_tactic: "Defense Evasion",
    mitre_technique: "T1070.001",
    tables: ["SecurityEvent", "DeviceProcessEvents"],
    query_frequency: "15m",
    query_period: "1h",
    source_name: "Elastic SOC / Integrations",
    description:
      "Detects Windows Security Event Log clearing (EventID 1102) or wevtutil/Clear-EventLog execution attempting to blind Sentinel ingestion.",
    vuln_rationale:
      "High-fidelity anti-forensics indicator triggered when attackers try to erase traces of initial-access CVE exploitation or lateral movement.",
    cve_keywords: ["log", "evasion", "anti-forensic", "tamper", "siem", "sentinel"],
    kql: `// Microsoft Sentinel — Security Event Log Cleared (EventID 1102 / wevtutil)
union isfuzzy=true
(SecurityEvent | where TimeGenerated > ago(1h) | where EventID == 1102 | project TimeGenerated, Computer, Account, Detail = "Security Event Log Cleared (1102)"),
(DeviceProcessEvents | where TimeGenerated > ago(1h) | where ProcessCommandLine has_any ("wevtutil cl", "Clear-EventLog", "Remove-EventLog") | project TimeGenerated, Computer = DeviceName, Account = AccountName, Detail = ProcessCommandLine)
| sort by TimeGenerated desc`,
  },
];
