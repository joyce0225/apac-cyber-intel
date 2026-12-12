export interface KqlDetection {
  id: string;
  title: string;
  attack_type: string;
  severity: "Critical" | "High" | "Medium" | "Low";
  mitre_tactic: string;
  mitre_technique: string;
  tables: string[];
  query_frequency: string;
  query_period: string;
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
    severity: "Critical",
    mitre_tactic: "Impact",
    mitre_technique: "T1490 / T1486",
    tables: ["DeviceProcessEvents", "DeviceFileEvents"],
    query_frequency: "15m",
    query_period: "1h",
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
    severity: "Critical",
    mitre_tactic: "Exfiltration",
    mitre_technique: "T1048 / T1567",
    tables: ["DeviceNetworkEvents", "OfficeActivity"],
    query_frequency: "1h",
    query_period: "24h",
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
    severity: "High",
    mitre_tactic: "Initial Access / Collection",
    mitre_technique: "T1566 / T1114.003",
    tables: ["OfficeActivity", "SigninLogs"],
    query_frequency: "30m",
    query_period: "6h",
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
    severity: "High",
    mitre_tactic: "Credential Access",
    mitre_technique: "T1556 / T1528",
    tables: ["SigninLogs", "EmailUrlInfo"],
    query_frequency: "30m",
    query_period: "4h",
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
    severity: "Critical",
    mitre_tactic: "Initial Access / Persistence",
    mitre_technique: "T1190 / T1505.003",
    tables: ["DeviceProcessEvents", "CommonSecurityLog"],
    query_frequency: "15m",
    query_period: "1h",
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
    severity: "Critical",
    mitre_tactic: "Initial Access / Execution",
    mitre_technique: "T1195.002",
    tables: ["DeviceNetworkEvents", "AuditLogs"],
    query_frequency: "1h",
    query_period: "12h",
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
    severity: "Medium",
    mitre_tactic: "Impact",
    mitre_technique: "T1498 / T1499",
    tables: ["AzureDiagnostics", "CommonSecurityLog"],
    query_frequency: "10m",
    query_period: "1h",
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
];
