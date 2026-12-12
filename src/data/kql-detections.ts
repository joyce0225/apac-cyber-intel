export interface KqlDetection {
  id: string;
  title: string;
  attack_type: string;
  category: string;
  severity: "Critical" | "High" | "Medium" | "Low";
  mitre_tactic: string;
  mitre_technique: string;
  tables: string[];
  query_frequency: string;
  query_period: string;
  source_name?: string;
  source_url?: string;
  description: string;
  kql: string;
  linked_incident_ids?: string[];
  linked_regions?: string[];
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
    tables: ["DeviceNetworkEvents", "OfficeActivity"],
    query_frequency: "1h",
    query_period: "24h",
    source_name: "APAC Cyber Intel",
    description:
      "Hunts for large outbound transfers to rare external IPs or mass SharePoint/OneDrive file downloads preceding extortion or data-leak incidents.",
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
      "Detects suspicious Exchange inbox forwarding/hiding rules (common in HK/APAC BEC and deepfake-assisted wire fraud) created shortly after risky sign-ins.",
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
    title: "Phishing / AiTM Token Theft — Impossible Travel & MFA Fatigue",
    attack_type: "Phishing / BEC",
    category: "Cloud Security",
    severity: "High",
    mitre_tactic: "Credential Access",
    mitre_technique: "T1556 / T1528",
    tables: ["SigninLogs", "EmailUrlInfo"],
    query_frequency: "30m",
    query_period: "4h",
    source_name: "APAC Cyber Intel",
    description:
      "Identifies Adversary-in-the-Middle (AiTM) session hijacking where a user authenticates from two distinct countries/ASNs within 30 minutes.",
    kql: `// Microsoft Sentinel — AiTM / Session Hijack Multi-Country Sign-In
SigninLogs
| where TimeGenerated > ago(4h)
| where ResultType == 0
| extend Country = tostring(LocationDetails.countryOrRegion)
| where isnotempty(Country)
| summarize Countries = make_set(Country), IPs = make_set(IPAddress), Apps = make_set(AppDisplayName), SignIns = count()
    by UserPrincipalName, bin(TimeGenerated, 30m)
| where array_length(Countries) > 1
| sort by SignIns desc`,
  },
  {
    id: "APAC-KQL-005",
    title: "Public-Facing Web / VPN Appliance Zero-Day Exploitation (Webshell Spawn)",
    attack_type: "Vulnerability Exploitation",
    category: "Detection Engineering",
    severity: "Critical",
    mitre_tactic: "Initial Access / Persistence",
    mitre_technique: "T1190 / T1505.003",
    tables: ["DeviceProcessEvents", "CommonSecurityLog"],
    query_frequency: "15m",
    query_period: "1h",
    source_name: "APAC Cyber Intel",
    description:
      "Detects web server or edge appliance processes spawning interactive shells (cmd, powershell, bash, sh, curl, certutil) — a primary indicator of CVE exploitation.",
    kql: `// Microsoft Sentinel — Web Server / Edge Process Spawning Shell (CVE Exploitation)
DeviceProcessEvents
| where TimeGenerated > ago(1h)
| where InitiatingProcessFileName in~ ("w3wp.exe", "httpd", "nginx", "apache2", "tomcat", "java.exe", "node.exe", "php-cgi.exe")
| where FileName in~ ("cmd.exe", "powershell.exe", "pwsh.exe", "sh", "bash", "curl", "wget", "certutil.exe", "whoami.exe")
| project TimeGenerated, DeviceName, InitiatingProcessFileName, FileName, ProcessCommandLine, AccountName
| sort by TimeGenerated desc`,
  },
  {
    id: "APAC-KQL-006",
    title: "Supply Chain / CI-CD Compromise — Unexpected Outbound Connections from Build Tools",
    attack_type: "Supply Chain",
    category: "Threat Intelligence",
    severity: "Critical",
    mitre_tactic: "Initial Access / Execution",
    mitre_technique: "T1195.002",
    tables: ["DeviceNetworkEvents", "AuditLogs"],
    query_frequency: "1h",
    query_period: "12h",
    source_name: "APAC Cyber Intel",
    description:
      "Hunts for build/package-manager processes (npm, pip, msbuild, gradle) initiating outbound connections to non-registry raw IPs or suspicious ports.",
    kql: `// Microsoft Sentinel — Build Tool Outbound Connection to Rare External IP
DeviceNetworkEvents
| where TimeGenerated > ago(12h)
| where InitiatingProcessFileName in~ ("node.exe", "npm", "python.exe", "python3", "pip", "msbuild.exe", "java.exe")
| where RemoteIPType == "Public"
| where RemotePort !in (80, 443, 53)
| project TimeGenerated, DeviceName, InitiatingProcessFileName, InitiatingProcessCommandLine, RemoteIP, RemotePort, RemoteUrl
| sort by TimeGenerated desc`,
  },
  {
    id: "APAC-KQL-007",
    title: "Volumetric DDoS / HTTP Flood Spike on Edge WAF & Firewall",
    attack_type: "DDoS",
    category: "Security Operations",
    severity: "Medium",
    mitre_tactic: "Impact",
    mitre_technique: "T1498 / T1499",
    tables: ["AzureDiagnostics", "CommonSecurityLog"],
    query_frequency: "10m",
    query_period: "1h",
    source_name: "APAC Cyber Intel",
    description:
      "Detects sharp spikes in HTTP 429/503 responses or blocked WAF/firewall requests per 5-minute window targeting APAC edge endpoints.",
    kql: `// Microsoft Sentinel — Edge WAF / Firewall DDoS Burst Detection
AzureDiagnostics
| where TimeGenerated > ago(1h)
| where Category in ("ApplicationGatewayAccessLog", "FrontDoorAccessLog", "AzureFirewallApplicationRule")
| summarize TotalReqs = count(), ErrorReqs = countif(toint(httpStatus_d) >= 500 or toint(httpStatus_d) == 429), UniqueIPs = dcount(clientIP_s)
    by bin(TimeGenerated, 5m), host_s
| where TotalReqs > 5000 and (todouble(ErrorReqs) / todouble(TotalReqs)) > 0.25
| sort by TimeGenerated desc`,
  },
  {
    id: "ELASTIC-KQL-008",
    title: "Entra ID OAuth Phishing — Illicit App Consent Grant (Mail/Files/Offline Access)",
    attack_type: "Phishing / BEC",
    category: "Threat Hunting",
    severity: "Critical",
    mitre_tactic: "Initial Access / Credential Access",
    mitre_technique: "T1528",
    tables: ["AuditLogs", "SigninLogs"],
    query_frequency: "15m",
    query_period: "6h",
    source_name: "Elastic Security Labs (Translated to Sentinel KQL)",
    source_url: "https://www.elastic.co/security-labs/blog/entra-id-oauth-phishing-detection",
    description:
      "Translated from Elastic Security Labs' Entra ID OAuth phishing research: detects users consenting to unverified/multi-tenant OAuth apps requesting high-risk Graph scopes (Mail.Read, Files.ReadWrite, offline_access).",
    kql: `// Microsoft Sentinel — Entra ID OAuth Phishing / Illicit Consent Grant
// Source: Elastic Security Labs (translated ECS -> Sentinel AuditLogs)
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
    id: "ELASTIC-KQL-009",
    title: "Entra ID OAuth Phishing — Device Code Flow Authentication Abuse",
    attack_type: "Phishing / BEC",
    category: "Threat Hunting",
    severity: "High",
    mitre_tactic: "Initial Access / Credential Access",
    mitre_technique: "T1528 / T1566",
    tables: ["SigninLogs"],
    query_frequency: "15m",
    query_period: "6h",
    source_name: "Elastic Security Labs (Translated to Sentinel KQL)",
    source_url: "https://www.elastic.co/security-labs/blog/entra-id-oauth-phishing-detection",
    description:
      "Hunts for Entra ID Device Code authentication flows (AuthenticationProtocol == 'deviceCode') from anomalous IPs, headless clients, or non-compliant devices.",
    kql: `// Microsoft Sentinel — Entra ID Device Code Phishing Hunt
// Source: Elastic Security Labs (translated ECS -> Sentinel SigninLogs)
SigninLogs
| where TimeGenerated > ago(6h)
| where AuthenticationProtocol =~ "deviceCode"
| extend DeviceTrust = tostring(DeviceDetail.trustType), IsManaged = tostring(DeviceDetail.isManaged), Country = tostring(LocationDetails.countryOrRegion)
| where ResultType == 0
| project TimeGenerated, UserPrincipalName, AppDisplayName, IPAddress, Country, UserAgent, DeviceTrust, IsManaged, RiskLevelDuringSignIn
| sort by TimeGenerated desc`,
  },
  {
    id: "APAC-KQL-010",
    title: "Unauthorized RMM Tool Execution (AnyDesk / ScreenConnect / RustDesk)",
    attack_type: "Ransomware / Extortion",
    category: "SOC",
    severity: "High",
    mitre_tactic: "Command and Control",
    mitre_technique: "T1219",
    tables: ["DeviceProcessEvents", "DeviceNetworkEvents"],
    query_frequency: "30m",
    query_period: "6h",
    source_name: "APAC Cyber Intel",
    description:
      "Detects unauthorized Remote Monitoring & Management (RMM) binaries frequently abused by ransomware affiliates for persistent access in APAC intrusions.",
    kql: `// Microsoft Sentinel — Unauthorized RMM Tool Execution
DeviceProcessEvents
| where TimeGenerated > ago(6h)
| where FileName in~ ("anydesk.exe", "rustdesk.exe", "screenconnect.clientservice.exe", "teamviewer.exe", "splashtop.exe", "meshagent.exe", "ngrok.exe", "cloudflared.exe")
| project TimeGenerated, DeviceName, AccountName, FileName, FolderPath, ProcessCommandLine, InitiatingProcessFileName
| sort by TimeGenerated desc`,
  },
  {
    id: "APAC-KQL-011",
    title: "LSASS Memory Credential Dumping (Comsvcs / Procdump / Mimikatz)",
    attack_type: "Data Breach / Exfiltration",
    category: "Malware Analysis",
    severity: "Critical",
    mitre_tactic: "Credential Access",
    mitre_technique: "T1003.001",
    tables: ["DeviceProcessEvents"],
    query_frequency: "15m",
    query_period: "1h",
    source_name: "APAC Cyber Intel",
    description:
      "Detects common LSASS credential-dumping command lines via rundll32 comsvcs.dll MiniDump, procdump, nanodump, or sekurlsa.",
    kql: `// Microsoft Sentinel — LSASS Credential Dumping Attempt
DeviceProcessEvents
| where TimeGenerated > ago(1h)
| where ProcessCommandLine has_any ("comsvcs.dll", "MiniDump", "sekurlsa", "lsass.dmp", "procdump", "nanodump")
| where ProcessCommandLine has_any ("lsass", "MiniDump", "sekurlsa", "-ma")
| project TimeGenerated, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
| sort by TimeGenerated desc`,
  },
  {
    id: "APAC-KQL-012",
    title: "Platform Internals — BYOVD Vulnerable Kernel Driver Load & EDR Tampering",
    attack_type: "Vulnerability Exploitation",
    category: "Platform Internals",
    severity: "Critical",
    mitre_tactic: "Defense Evasion / Privilege Escalation",
    mitre_technique: "T1068 / T1562.001",
    tables: ["DeviceEvents", "DeviceProcessEvents"],
    query_frequency: "15m",
    query_period: "6h",
    source_name: "Elastic Threat Command (Translated to Sentinel KQL)",
    description:
      "Detects suspicious kernel driver loads from user-writable paths (Temp/Users/ProgramData) or sc.exe create type= kernel used in BYOVD EDR-killer attacks.",
    kql: `// Microsoft Sentinel — BYOVD Kernel Driver Creation / Load from Non-System Path
DeviceProcessEvents
| where TimeGenerated > ago(6h)
| where FileName in~ ("sc.exe", "pnputil.exe", "drvinst.exe")
| where ProcessCommandLine has_any ("type= kernel", "type=kernel", ".sys", "/add-driver")
| where ProcessCommandLine has_any ("\\\\Users\\\\", "\\\\Temp\\\\", "\\\\ProgramData\\\\", "\\\\Public\\\\")
| project TimeGenerated, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
| sort by TimeGenerated desc`,
  },
  {
    id: "APAC-KQL-013",
    title: "AI Security & Automation — Unauthorized AI Agent / MCP Shell Execution",
    attack_type: "AI-Assisted / Deepfake Fraud",
    category: "AI & Automation",
    severity: "High",
    mitre_tactic: "Execution / Exfiltration",
    mitre_technique: "T1059 / T1567",
    tables: ["DeviceProcessEvents", "DeviceNetworkEvents"],
    query_frequency: "30m",
    query_period: "6h",
    source_name: "APAC Cyber Intel / AI Security",
    description:
      "Hunts for local AI agent / MCP server runtimes spawning unexpected shells or exfiltrating credentials (.env, .aws, id_rsa) via curl/powershell.",
    kql: `// Microsoft Sentinel — AI Agent / MCP Runtime Accessing Secrets or Spawning Shell
DeviceProcessEvents
| where TimeGenerated > ago(6h)
| where InitiatingProcessCommandLine has_any ("mcp", "langchain", "autogpt", "ollama", "openclaw", "claude")
| where ProcessCommandLine has_any (".env", ".aws/credentials", "id_rsa", "curl ", "Invoke-WebRequest", "nc ", "base64")
| project TimeGenerated, DeviceName, AccountName, InitiatingProcessFileName, InitiatingProcessCommandLine, FileName, ProcessCommandLine
| sort by TimeGenerated desc`,
  },
  {
    id: "APAC-KQL-014",
    title: "Cloud Security — Azure Key Vault Mass Secret Enumeration",
    attack_type: "Data Breach / Exfiltration",
    category: "Cloud Security",
    severity: "High",
    mitre_tactic: "Credential Access",
    mitre_technique: "T1555.006",
    tables: ["AzureDiagnostics"],
    query_frequency: "30m",
    query_period: "6h",
    source_name: "Elastic Cloud Security (Translated to Sentinel KQL)",
    description:
      "Detects a single caller IP or identity listing/reading an anomalous number of secrets or certificates from Azure Key Vault in a short window.",
    kql: `// Microsoft Sentinel — Azure Key Vault Mass Secret Enumeration
AzureDiagnostics
| where TimeGenerated > ago(6h)
| where ResourceProvider == "MICROSOFT.KEYVAULT"
| where OperationName in ("SecretGet", "SecretList", "KeyGet", "CertificateGet")
| summarize SecretOps = count(), DistinctSecrets = dcount(id_s), Vaults = make_set(Resource)
    by CallerIPAddress, identity_claim_upn_s, bin(TimeGenerated, 15m)
| where SecretOps > 25
| sort by SecretOps desc`,
  },
  {
    id: "APAC-KQL-015",
    title: "Integrations & Tools — Sentinel / Defender Security Log Clearing",
    attack_type: "Cyber Incident",
    category: "Integrations & Tools",
    severity: "Critical",
    mitre_tactic: "Defense Evasion",
    mitre_technique: "T1070.001",
    tables: ["SecurityEvent", "DeviceProcessEvents"],
    query_frequency: "15m",
    query_period: "1h",
    source_name: "Elastic SOC / Integrations (Translated to Sentinel KQL)",
    description:
      "Detects Windows Security Event Log clearing (EventID 1102) or wevtutil/Clear-EventLog execution attempting to blind SIEM ingestion.",
    kql: `// Microsoft Sentinel — Security Event Log Cleared (EventID 1102 / wevtutil)
union isfuzzy=true
(SecurityEvent | where TimeGenerated > ago(1h) | where EventID == 1102 | project TimeGenerated, Computer, Account, Detail = "Security Event Log Cleared (1102)"),
(DeviceProcessEvents | where TimeGenerated > ago(1h) | where ProcessCommandLine has_any ("wevtutil cl", "Clear-EventLog", "Remove-EventLog") | project TimeGenerated, Computer = DeviceName, Account = AccountName, Detail = ProcessCommandLine)
| sort by TimeGenerated desc`,
  },
];
