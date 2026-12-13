import type { AttackSurface } from "./ioc-patterns";

// ============================================================================
// Purple-Team Playbooks, Endpoint Hunt Matrix & Offline Artifact Triage Engine
// Infuses 5 operational skills into the APAC Sentinel SOC Dashboard:
//   1. external-enumeration    (11-phase passive ASM, 6-source enum, dual-CDN, Azure tenantId)
//   2. cloud-bucket-brute      (APAC cloud storage permutations: AWS/Alibaba OSS/Oracle/GCP)
//   3. endpoint-threat-hunt    (8-phase cross-OS read-only hunt + T1/T2 blind spots)
//   4. burpsuite-project-parser (NDJSON auditItems/proxyHistory parsing + Severity x Confidence)
//   5. free-triager            (prior-art dedup, decoupled impact vs confidence, needs_information)
// ============================================================================

export type AuthorizationScope =
  | "passive-osint"
  | "authorized-active"
  | "aggressive-3rdparty";

export type TriageSeverity = "Critical" | "High" | "Medium" | "Low" | "Info";
export type TriageConfidence = "Certain" | "Firm" | "Tentative";
export type TriageVerdict =
  | "actionable"
  | "needs_verification"
  | "needs_information"
  | "noise_filtered";

// ----------------------------------------------------------------------------
// 1. Authorized External ASM & APAC Cloud Bucket Generator
// ----------------------------------------------------------------------------

export interface CloudBucketProviderSpec {
  provider: string;
  regions: string[];
  endpoint_template: string;
  fail_indications: string[];
  sentinel_table: string;
}

export interface ScopedBucketProbe {
  provider: string;
  regions: string[];
  endpoint_template: string;
  fail_indications: string[];
  sample_command: string;
}

export interface ScopedShodanDork {
  label: string;
  platform: "Shodan" | "Censys" | "FOFA" | "urlscan";
  query: string;
}

export interface ScopedReconStep {
  id: string;
  phase: string;
  skill_source: "external-enumeration" | "cloud-bucket-brute";
  title: string;
  authorization_scope: AuthorizationScope;
  attack_surface: AttackSurface;
  mitre_techniques: string[];
  description: string;
  command: string;
  expected_signals: string[];
  sentinel_tables: string[];
  sentinel_kql: string;
}

export interface ScopedReconPlaybook {
  target_domain: string;
  root_label: string;
  org: string;
  asn: string;
  generated_at: string;
  authorization_notice: string;
  shodan_dorks: ScopedShodanDork[];
  bucket_candidates: string[];
  apac_bucket_probes: ScopedBucketProbe[];
  steps: ScopedReconStep[];
}

export const APAC_CLOUD_BUCKET_PROVIDERS: CloudBucketProviderSpec[] = [
  {
    provider: "AWS S3 (APAC)",
    regions: ["ap-east-1", "ap-southeast-1", "ap-northeast-1", "ap-southeast-2"],
    endpoint_template: "https://{name}.s3-{region}.amazonaws.com",
    fail_indications: [
      "AccessDenied",
      "NoSuchBucket",
      "PermanentRedirect",
      "IllegalLocationConstraintException",
      "AllAccessDisabled",
    ],
    sentinel_table: "AWSCloudTrail",
  },
  {
    provider: "Alibaba Cloud OSS (APAC)",
    regions: ["oss-cn-hongkong", "oss-ap-southeast-1", "oss-ap-northeast-1"],
    endpoint_template: "https://{name}.{region}.aliyuncs.com",
    fail_indications: ["NoSuchBucket", "AccessDenied", "InvalidBucketName"],
    sentinel_table: "CommonSecurityLog",
  },
  {
    provider: "Oracle Cloud Object Storage (APAC)",
    regions: ["ap-singapore-1", "ap-tokyo-1", "ap-sydney-1"],
    endpoint_template: "https://{name}.compat.objectstorage.{region}.oraclecloud.com",
    fail_indications: ["AnonymousUserSubject", "BucketNotFound", "NoSuchBucket"],
    sentinel_table: "CommonSecurityLog",
  },
  {
    provider: "Google Cloud Storage (GCS)",
    regions: ["global"],
    endpoint_template: "https://www.googleapis.com/storage/v1/b/{name}",
    fail_indications: [
      "The specified bucket does not exist",
      "Anonymous caller does not have storage.buckets.get",
    ],
    sentinel_table: "GCPAuditLogs",
  },
];

const BUCKET_COMMON_COMPANY_WORDS = [
  "company",
  "group",
  "tech",
  "solutions",
  "international",
  "services",
  "world",
  "global",
  "ai",
  "io",
  "team",
  "inc",
  "ask",
  "digital",
  "data",
  "bits",
  "bit",
  "open",
  "edu",
  "learning",
  "auto",
  "stack",
];

const BUCKET_SUFFIX_WORDS = [
  "archive",
  "artifacts",
  "assets",
  "backup",
  "bucket",
  "data",
  "dev",
  "dev-data",
  "devops",
  "files",
  "git",
  "logs",
  "media",
  "ops",
  "prod",
  "prod-data",
  "prod-files",
  "reports",
  "scripts",
  "stage",
  "staging",
  "static",
  "storage",
  "temp",
  "terraform",
  "tf",
  "tf-files",
  "test",
  "uploads",
  "user-files",
];

const MULTI_PART_TLDS = new Set([
  "com.hk",
  "org.hk",
  "gov.hk",
  "edu.hk",
  "net.hk",
  "com.sg",
  "org.sg",
  "gov.sg",
  "edu.sg",
  "com.au",
  "org.au",
  "gov.au",
  "net.au",
  "co.jp",
  "or.jp",
  "go.jp",
  "ne.jp",
  "com.tw",
  "org.tw",
  "gov.tw",
  "co.kr",
  "or.kr",
  "go.kr",
  "com.my",
  "gov.my",
  "co.in",
  "org.in",
  "gov.in",
  "co.nz",
  "co.uk",
  "org.uk",
  "com.cn",
  "co.id",
  "co.th",
  "com.vn",
  "com.ph",
]);

function sanitizeDomain(input: string): string {
  const cleaned = input
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, "")
    .replace(/\/.*$/, "")
    .replace(/:\d+$/, "")
    .replace(/[^a-z0-9.-]/g, "")
    .replace(/^\.+|\.+$/g, "");
  return cleaned || "example.com";
}

function sanitizeLabel(input: string | undefined, fallback: string): string {
  if (!input) return fallback;
  const cleaned = input.trim().replace(/[`$;&|<>'"\\\r\n]/g, "");
  return cleaned || fallback;
}

function sanitizeAsn(input: string | undefined): string {
  if (!input) return "";
  const digits = input.trim().toUpperCase().replace(/^AS/, "").replace(/[^0-9]/g, "");
  return digits ? `AS${digits}` : "";
}

function extractRootLabel(domain: string): string {
  const parts = domain.split(".").filter(Boolean);
  if (parts.length <= 1) return parts[0] || "target";
  const lastTwo = parts.slice(-2).join(".");
  if (parts.length >= 3 && MULTI_PART_TLDS.has(lastTwo)) {
    return parts[parts.length - 3];
  }
  return parts[parts.length - 2];
}

function escapeKqlString(value: string): string {
  return value.replace(/\\/g, "\\\\").replace(/"/g, '\\"');
}

/**
 * Deterministic `cloud-bucket-brute` candidate permutation generator.
 * Implements root-label extraction, hyphen splitting + initials, common-word stripping,
 * and standard bucket naming templates (capped to a practical reviewable list).
 */
export function generateBucketCandidates(
  domain: string,
  org?: string,
  limit = 64
): string[] {
  const cleanDomain = sanitizeDomain(domain);
  const root = extractRootLabel(cleanDomain);
  const variations: Array<[string] | [string, string]> = [[root]];

  if (root.includes("-")) {
    const idx = root.indexOf("-");
    const first = root.slice(0, idx);
    const second = root.slice(idx + 1);
    if (first && second) {
      variations.push([first, second]);
      variations.push([`${first[0]}${second[0]}`]);
    }
  }

  for (const word of BUCKET_COMMON_COMPANY_WORDS) {
    if (root.includes(word) && root !== word) {
      const stripped = root.replace(word, "").replace(/^-+|-+$/g, "");
      if (stripped.length >= 2) {
        variations.push([stripped]);
      }
      const idx = root.indexOf(word);
      const before = root.slice(0, idx).replace(/-+$/g, "");
      const after = root.slice(idx + word.length).replace(/^-+/g, "");
      if (before && after) {
        variations.push([`${before[0]}${after[0]}`]);
      }
    }
  }

  if (org) {
    const orgSlug = org
      .trim()
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, "-")
      .replace(/^-+|-+$/g, "");
    if (orgSlug && orgSlug !== root && orgSlug.length >= 2) {
      variations.push([orgSlug]);
    }
  }

  const seen = new Set<string>();
  const add = (candidate: string) => {
    const normalized = candidate.toLowerCase().replace(/^[-_]+|[-_]+$/g, "");
    if (
      normalized.length >= 3 &&
      normalized.length <= 63 &&
      /^[a-z0-9][a-z0-9._-]*[a-z0-9]$/.test(normalized)
    ) {
      seen.add(normalized);
    }
  };

  // Bare variations first
  for (const v of variations) {
    add(v[0]);
    if (v.length === 2) {
      add(`${v[0]}${v[1]}`);
      add(`${v[0]}-${v[1]}`);
    }
  }

  // Suffix permutations across primary templates
  for (const suffix of BUCKET_SUFFIX_WORDS) {
    for (const v of variations) {
      if (seen.size >= limit) break;
      add(`${v[0]}-${suffix}`);
      add(`${v[0]}_${suffix}`);
      add(`${suffix}-${v[0]}`);
      add(`${v[0]}${suffix}`);
      if (v.length === 2) {
        add(`${v[0]}${v[1]}-${suffix}`);
        add(`${v[0]}-${v[1]}-${suffix}`);
      }
    }
    if (seen.size >= limit) break;
  }

  return Array.from(seen).slice(0, limit);
}

/**
 * Generates an authorized External ASM + APAC Cloud Bucket purple-team playbook
 * paired 1:1 with Microsoft Sentinel KQL counter-detections.
 */
export function buildScopedReconPlaybook(
  domain: string,
  org?: string,
  asn?: string
): ScopedReconPlaybook {
  const cleanDomain = sanitizeDomain(domain);
  const rootLabel = extractRootLabel(cleanDomain);
  const cleanOrg = sanitizeLabel(org, rootLabel);
  const cleanAsn = sanitizeAsn(asn);
  const escapedDomainRegex = cleanDomain.replace(/\./g, "\\.");
  const kqlDomain = escapeKqlString(cleanDomain);
  const kqlRoot = escapeKqlString(rootLabel);

  const bucketCandidates = generateBucketCandidates(cleanDomain, cleanOrg, 48);
  const sampleBucket = bucketCandidates[1] || `${rootLabel}-backup`;

  const shodanDorks: ScopedShodanDork[] = [
    {
      label: "TLS Certificate CN / SAN Scope",
      platform: "Shodan",
      query: `ssl.cert.subject.cn:"${cleanDomain}" OR hostname:"${cleanDomain}"`,
    },
    {
      label: "Organization & Exposed AI / API Ports",
      platform: "Shodan",
      query: cleanAsn
        ? `asn:${cleanAsn} port:80,443,3000,7860,8000,8080,8443,11434`
        : `org:"${cleanOrg}" port:80,443,3000,7860,8000,8080,8443,11434`,
    },
    {
      label: "Censys Origin & Dual-CDN Discovery",
      platform: "Censys",
      query: `services.tls.certificates.leaf_data.names: "${cleanDomain}" and not autonomous_system.name: "CLOUDFLARE"`,
    },
    {
      label: "urlscan Passive Domain & Redirects",
      platform: "urlscan",
      query: `domain:${cleanDomain}`,
    },
  ];

  const apacBucketProbes: ScopedBucketProbe[] = [
    {
      provider: "AWS S3 (ap-east-1 Hong Kong / ap-southeast-1 Singapore)",
      regions: ["ap-east-1", "ap-southeast-1"],
      endpoint_template: "https://{name}.s3-{region}.amazonaws.com",
      fail_indications: APAC_CLOUD_BUCKET_PROVIDERS[0].fail_indications,
      sample_command: `for region in ap-east-1 ap-southeast-1; do
  curl -s --max-time 5 "https://${sampleBucket}.s3-\${region}.amazonaws.com" \\
    | grep -qiE 'AccessDenied|NoSuchBucket|PermanentRedirect|IllegalLocationConstraintException|AllAccessDisabled' \\
    && echo "AWS \${region}: private/missing" || echo "AWS \${region}: EXPOSED -> https://${sampleBucket}.s3-\${region}.amazonaws.com"
done`,
    },
    {
      provider: "Alibaba Cloud OSS (oss-cn-hongkong / oss-ap-southeast-1)",
      regions: ["oss-cn-hongkong", "oss-ap-southeast-1"],
      endpoint_template: "https://{name}.{region}.aliyuncs.com",
      fail_indications: APAC_CLOUD_BUCKET_PROVIDERS[1].fail_indications,
      sample_command: `for region in oss-cn-hongkong oss-ap-southeast-1; do
  curl -s --max-time 5 "https://${sampleBucket}.\${region}.aliyuncs.com" \\
    | grep -qiE 'NoSuchBucket|AccessDenied|InvalidBucketName' \\
    && echo "Alibaba OSS \${region}: private/missing" || echo "Alibaba OSS \${region}: EXPOSED -> https://${sampleBucket}.\${region}.aliyuncs.com"
done`,
    },
    {
      provider: "Oracle Cloud Object Storage (ap-singapore-1 / ap-tokyo-1 / ap-sydney-1)",
      regions: ["ap-singapore-1", "ap-tokyo-1", "ap-sydney-1"],
      endpoint_template: "https://{name}.compat.objectstorage.{region}.oraclecloud.com",
      fail_indications: APAC_CLOUD_BUCKET_PROVIDERS[2].fail_indications,
      sample_command: `for region in ap-singapore-1 ap-tokyo-1 ap-sydney-1; do
  curl -s --max-time 5 "https://${sampleBucket}.compat.objectstorage.\${region}.oraclecloud.com" \\
    | grep -qiE 'AnonymousUserSubject|BucketNotFound|NoSuchBucket' \\
    && echo "Oracle \${region}: private/missing" || echo "Oracle \${region}: EXPOSED -> https://${sampleBucket}.compat.objectstorage.\${region}.oraclecloud.com"
done`,
    },
    {
      provider: "Google Cloud Storage (GCS)",
      regions: ["global"],
      endpoint_template: "https://www.googleapis.com/storage/v1/b/{name}",
      fail_indications: APAC_CLOUD_BUCKET_PROVIDERS[3].fail_indications,
      sample_command: `curl -s --max-time 5 "https://www.googleapis.com/storage/v1/b/${sampleBucket}" \\
  | grep -qiE 'does not exist|does not have storage.buckets.get' \\
  && echo "GCP GCS: private/missing" || echo "GCP GCS: EXPOSED -> https://${sampleBucket}.storage.googleapis.com/"`,
    },
  ];

  const steps: ScopedReconStep[] = [
    {
      id: "ASM-P1-OWNERSHIP",
      phase: "Phase 1 · Ownership & Attribution",
      skill_source: "external-enumeration",
      title: "Passive WHOIS + NS / MX / TXT Ownership Correlation",
      authorization_scope: "passive-osint",
      attack_surface: "Account Takeover / Identity",
      mitre_techniques: ["T1590.002", "T1596.002"],
      description:
        "Verify domain ownership via identical Nameserver pairs and shared MX/TXT records (Microsoft 365 *.mail.protection.outlook.com, MS=ms* Azure verification) rather than privacy-protected WHOIS registrant names.",
      command: `# Phase 1: Passive DNS ownership & M365/Azure TXT correlation (authorized OSINT)
whois ${cleanDomain} | grep -iE 'registrar|creation|name server|registrant'
dig NS ${cleanDomain} +short | sort
dig MX ${cleanDomain} +short
dig TXT ${cleanDomain} +short | grep -iE 'MS=|spf|dmarc|google-site-verification|atlassian|azure'`,
      expected_signals: [
        "Shared NS pair across sister/subsidiary domains confirms same DNS owner",
        "*.mail.protection.outlook.com MX + MS=ms* TXT confirms Microsoft 365 / Entra ID footprint",
        "Prevents squatter-domain false positives before subdomain enumeration",
      ],
      sentinel_tables: ["DnsEvents", "CommonSecurityLog"],
      sentinel_kql: `// Sentinel Counter-Detection: High-Volume External DNS Reconnaissance / TXT & NS Probing
DnsEvents
| where TimeGenerated > ago(24h)
| where Name has "${kqlDomain}"
| where QueryType in ("NS", "MX", "TXT", "AXFR", "ANY")
| summarize QueryCount = count(), DistinctTypes = make_set(QueryType), SampleNames = make_set(Name, 10) by ClientIP, bin(TimeGenerated, 15m)
| where QueryCount >= 10 or array_length(DistinctTypes) >= 3
| sort by QueryCount desc`,
    },
    {
      id: "ASM-P2-SUBDOMAINS",
      phase: "Phase 2 · 6-Source Subdomain Enumeration",
      skill_source: "external-enumeration",
      title: "Parallel 6-Source Passive Subdomain Discovery",
      authorization_scope: "passive-osint",
      attack_surface: "Edge Appliance / VPN",
      mitre_techniques: ["T1590.001", "T1596.001"],
      description:
        "Query crt.sh, HackerTarget, Wayback CDX, urlscan.io, RapidDNS, and AlienVault OTX in parallel, then deduplicate into subdomains_unique.txt (never rely on crt.sh alone).",
      command: `# Phase 2: Parallel 6-source passive subdomain enumeration for ${cleanDomain}
{
  curl -s "https://crt.sh/?q=%25.${cleanDomain}&output=json" | jq -r '.[].name_value' 2>/dev/null | tr ',' '\\n' | grep -v '^\\*'
  curl -s "https://api.hackertarget.com/hostsearch/?q=${cleanDomain}" | cut -d',' -f1
  curl -s "https://web.archive.org/cdx/search/cdx?url=*.${cleanDomain}&output=text&fl=original&collapse=urlkey" | grep -oE '[a-zA-Z0-9._-]+\\.${escapedDomainRegex}'
  curl -s "https://urlscan.io/api/v1/search/?q=domain:${cleanDomain}&size=100" | jq -r '.results[].page.domain' 2>/dev/null
  curl -s "https://rapiddns.io/subdomain/${cleanDomain}?full=1" | grep -oE '[a-zA-Z0-9._-]+\\.${escapedDomainRegex}'
  curl -s "https://otx.alienvault.com/api/v1/indicators/domain/${cleanDomain}/passive_dns" | jq -r '.passive_dns[].hostname' 2>/dev/null
} | tr '[:upper:]' '[:lower:]' | sort -u > subdomains_unique.txt && wc -l subdomains_unique.txt`,
      expected_signals: [
        "Consolidated unique subdomain inventory across CT logs, passive DNS, and web archives",
        "Surfaces shadow IT, staging/dev APIs, VPN portals, and forgotten SaaS CNAMEs",
      ],
      sentinel_tables: ["CommonSecurityLog", "W3CIISLog"],
      sentinel_kql: `// Sentinel Counter-Detection: Follow-on Burst Probing Across Newly Enumerated Subdomains
CommonSecurityLog
| where TimeGenerated > ago(24h)
| where DestinationHostName endswith "${kqlDomain}" or RequestURL has "${kqlDomain}"
| summarize DistinctSubdomains = dcount(DestinationHostName), Requests = count(), SampleHosts = make_set(DestinationHostName, 15) by SourceIP, bin(TimeGenerated, 10m)
| where DistinctSubdomains >= 15
| sort by DistinctSubdomains desc`,
    },
    {
      id: "ASM-P4-HEADERS-DUALCDN",
      phase: "Phase 3–6 · Header Harvest, Dual-CDN & Azure AD Tenant ID",
      skill_source: "external-enumeration",
      title: "One-Pass JSONL Header Harvest + Dual-CDN & Entra ID tenantId Check",
      authorization_scope: "authorized-active",
      attack_surface: "API / LLM Endpoint",
      mitre_techniques: ["T1592.004", "T1595.002", "T1589.001"],
      description:
        "Harvest all HTTP response headers in a single pass as JSONL (compatible with the Offline Artifact Triager below), detecting Cloudflare+CloudFront dual-CDN chains, direct gunicorn backends, ACAO: *, HTTP 525, and leaked Azure AD tenantId= UUIDs.",
      command: `# Phase 3-6: One-pass header harvest (JSONL) + Dual-CDN & Azure AD tenantId check
while read -r sub; do
  ip=$(dig +short A "$sub" 2>/dev/null | grep -m1 -oE '[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+')
  [ -z "$ip" ] && continue
  hdrs=$(curl -sk --max-time 10 -D - -o /dev/null "https://$sub" 2>/dev/null | head -n 60)
  status=$(printf '%s\\n' "$hdrs" | head -n 1 | grep -oE '[0-9]{3}')
  python3 -c 'import sys,json; lines=sys.stdin.read().splitlines(); h={};
for l in lines[1:]:
  if ": " in l:
    k,v=l.split(": ",1); h[k.lower().strip()]=v.strip()
print(json.dumps({"subdomain":sys.argv[1],"status":sys.argv[2],"ip":sys.argv[3],**h}))' "$sub" "$status" "$ip" <<< "$hdrs"
done < subdomains_unique.txt | tee headers_${rootLabel}.jsonl

# Quick Entra ID OpenID tenant & federation check (authorized passive endpoint)
curl -s "https://login.microsoftonline.com/${cleanDomain}/v2.0/.well-known/openid-configuration" | jq '{issuer, token_endpoint}'`,
      expected_signals: [
        "server: cloudflare + via: *.cloudfront.net confirms Dual CDN + x-amz-cf-pop region",
        "server: gunicorn / unicorn without CDN indicates direct WAF-bypassed backend",
        "location: *launcher.myapps.microsoft.com*?tenantId=<UUID> leaks Entra ID tenant",
        "access-control-allow-origin: * or HTTP 525 origin SSL failure auto-flagged",
      ],
      sentinel_tables: ["CommonSecurityLog", "SigninLogs", "AzureDiagnostics"],
      sentinel_kql: `// Sentinel Counter-Detection: Recon Header Sweep + Unauthenticated Entra Tenant Enumeration
union isfuzzy=true
(
  CommonSecurityLog
  | where TimeGenerated > ago(24h)
  | where DestinationHostName endswith "${kqlDomain}"
  | where RequestMethod in ("HEAD", "GET", "OPTIONS")
  | summarize SubdomainsTouched = dcount(DestinationHostName), Status525 = countif(toint(ReceiptTime) == 525 or AdditionalExtensions has "525"), Requests = count() by SourceIP, bin(TimeGenerated, 15m)
  | where SubdomainsTouched >= 10
  | extend SignalType = "HTTPHeaderSweep"
),
(
  SigninLogs
  | where TimeGenerated > ago(24h)
  | where UserPrincipalName endswith "@${kqlDomain}"
  | where ResultType in ("50034", "50126", "50053") // Invalid user / bad password / smart lockout
  | summarize FailedAttempts = count(), DistinctUsers = dcount(UserPrincipalName) by IPAddress, bin(TimeGenerated, 15m)
  | where DistinctUsers >= 5
  | extend SignalType = "PostTenantReconPasswordSpray"
)`,
    },
    {
      id: "ASM-P8-DIRECT-ORIGIN",
      phase: "Phase 7–8 · Direct-Origin Web Port Probe",
      skill_source: "external-enumeration",
      title: "Nonintrusive Direct-IP Web Port Check (Skip WAF/CDN IPs)",
      authorization_scope: "authorized-active",
      attack_surface: "Edge Appliance / VPN",
      mitre_techniques: ["T1595.001", "T1190"],
      description:
        "Probe only direct non-Cloudflare origin IPs across strategic application ports (80, 443, 8080, 8443, 3000, 4443) to identify WAF-bypassed management, API, or LLM panels.",
      command: `# Phase 8: Direct-origin nonintrusive web port check (exclude Cloudflare/Akamai/Fastly CIDRs)
for host in $(jq -r 'select((.server // "" | ascii_downcase | contains("cloudflare")) | not) | .ip' headers_${rootLabel}.jsonl | sort -u); do
  for port in 80 443 8080 8443 3000 4443; do
    scheme=$( [ "$port" = "443" ] || [ "$port" = "8443" ] || [ "$port" = "4443" ] && echo https || echo http )
    code=$(curl -sk --max-time 5 -o /dev/null -w "%{http_code}" "\${scheme}://\${host}:\${port}/")
    [ "$code" != "000" ] && echo "\${host}:\${port} -> HTTP \${code}"
  done
done`,
      expected_signals: [
        "Direct origin responds on 8080/8443/3000/4443 bypassing outer Cloudflare WAF",
        "Exposes internal dashboards, Langflow/OpenWebUI/MCP listeners, or VPN login portals",
      ],
      sentinel_tables: ["CommonSecurityLog", "AzureDiagnostics"],
      sentinel_kql: `// Sentinel Counter-Detection: Direct-Origin Multi-Port Web Probing Bypassing WAF/CDN
CommonSecurityLog
| where TimeGenerated > ago(24h)
| where DestinationPort in (80, 443, 3000, 4443, 8080, 8443)
| where DestinationHostName endswith "${kqlDomain}" or RequestURL has "${kqlDomain}"
| summarize PortsProbed = make_set(DestinationPort), PortCount = dcount(DestinationPort), Hits = count() by SourceIP, DestinationIP, bin(TimeGenerated, 10m)
| where PortCount >= 3
| sort by PortCount desc, Hits desc`,
    },
    {
      id: "CBB-APAC-BUCKETS",
      phase: "Cloud · APAC Multi-Provider Bucket Exposure",
      skill_source: "cloud-bucket-brute",
      title: "APAC Cloud Storage Permutation Sweep (AWS / Alibaba OSS / Oracle / GCP)",
      authorization_scope: "aggressive-3rdparty",
      attack_surface: "Cloud Control Plane",
      mitre_techniques: ["T1580", "T1530", "T1619"],
      description:
        "Test scoped organization bucket permutations across AWS APAC (ap-east-1, ap-southeast-1), Alibaba OSS (oss-cn-hongkong, oss-ap-southeast-1), Oracle Cloud APAC (ap-singapore-1, ap-tokyo-1, ap-sydney-1), and GCP GCS using provider-specific fail-indication filtering.",
      command: `# Authorized APAC Cloud Bucket Exposure Check for ${cleanDomain} (${bucketCandidates.length} candidates generated)
cat <<'EOF' > buckets_${rootLabel}.txt
${bucketCandidates.slice(0, 16).join("\n")}
EOF

while read -r name; do
  # AWS S3 (Hong Kong & Singapore)
  for r in ap-east-1 ap-southeast-1; do
    curl -s --max-time 5 "https://\${name}.s3-\${r}.amazonaws.com" \\
      | grep -qiE 'AccessDenied|NoSuchBucket|PermanentRedirect|IllegalLocationConstraintException|AllAccessDisabled|Burp Suite Professional' \\
      || echo "[EXPOSED] AWS S3 (\${r}): https://\${name}.s3-\${r}.amazonaws.com"
  done
  # Alibaba OSS (Hong Kong & Singapore)
  for r in oss-cn-hongkong oss-ap-southeast-1; do
    curl -s --max-time 5 "https://\${name}.\${r}.aliyuncs.com" \\
      | grep -qiE 'NoSuchBucket|AccessDenied|InvalidBucketName' \\
      || echo "[EXPOSED] Alibaba OSS (\${r}): https://\${name}.\${r}.aliyuncs.com"
  done
  # Oracle Cloud Object Storage (Singapore, Tokyo, Sydney)
  for r in ap-singapore-1 ap-tokyo-1 ap-sydney-1; do
    curl -s --max-time 5 "https://\${name}.compat.objectstorage.\${r}.oraclecloud.com" \\
      | grep -qiE 'AnonymousUserSubject|BucketNotFound|NoSuchBucket' \\
      || echo "[EXPOSED] Oracle OCI (\${r}): https://\${name}.compat.objectstorage.\${r}.oraclecloud.com"
  done
  # GCP GCS
  curl -s --max-time 5 "https://www.googleapis.com/storage/v1/b/\${name}" \\
    | grep -qiE 'does not exist|does not have storage.buckets.get' \\
    || echo "[EXPOSED] GCP GCS: https://\${name}.storage.googleapis.com/"
done < buckets_${rootLabel}.txt`,
      expected_signals: [
        "Any 200 XML <ListBucketResult> or JSON bucket metadata without provider fail strings = exposed bucket",
        "Verify whether objects are anonymously listable/readable before rating impact severity",
        "Report partial/rate-limited sweeps explicitly — never mark an incomplete run Clean",
      ],
      sentinel_tables: ["AWSCloudTrail", "AzureDiagnostics", "CommonSecurityLog"],
      sentinel_kql: `// Sentinel Counter-Detection: Anonymous Cloud Storage Enumeration & Public Bucket Access
union isfuzzy=true
(
  AWSCloudTrail
  | where TimeGenerated > ago(24h)
  | where EventSource == "s3.amazonaws.com"
  | where EventName in ("ListObjects", "ListObjectsV2", "GetBucketAcl", "GetBucketLocation", "GetObject")
  | where UserIdentityType == "AWSAccount" or isempty(UserIdentityAccountId) or ErrorCode in ("AccessDenied", "NoSuchBucket")
  | where RequestParameters has "${kqlRoot}" or Resources has "${kqlRoot}"
  | summarize Events = count(), Errors = countif(isnotempty(ErrorCode)), Buckets = make_set(RequestParameters, 10) by SourceIpAddress, AWSRegion, bin(TimeGenerated, 15m)
  | where Events >= 10
  | extend TelemetrySource = "AWSCloudTrail"
),
(
  AzureDiagnostics
  | where TimeGenerated > ago(24h)
  | where Category == "StorageRead"
  | where AuthenticationType_s == "Anonymous" or StatusCode_d in (403, 404)
  | where Uri_s has "${kqlRoot}"
  | summarize Events = count(), DistinctPaths = dcount(Uri_s) by CallerIpAddress, Resource, bin(TimeGenerated, 15m)
  | where Events >= 10
  | extend TelemetrySource = "AzureStorageBlobLogs"
)`,
    },
  ];

  return {
    target_domain: cleanDomain,
    root_label: rootLabel,
    org: cleanOrg,
    asn: cleanAsn,
    generated_at: new Date().toISOString(),
    authorization_notice:
      "Authorized Purple-Team Use Only: Run passive OSINT and active/3rd-party bucket probes strictly against domains, ASNs, and cloud accounts you own or have written contractual permission to test.",
    shodan_dorks: shodanDorks,
    bucket_candidates: bucketCandidates,
    apac_bucket_probes: apacBucketProbes,
    steps,
  };
}

// ----------------------------------------------------------------------------
// 2. Endpoint 8-Phase Purple-Team Hunt Matrix (`endpoint-threat-hunt`)
// ----------------------------------------------------------------------------

export interface EndpointBlindSpots {
  t1_only: string;
  t2_and_native: string;
  remediation: string;
}

export interface EndpointHuntPhase {
  phase: number;
  id: string;
  name: string;
  attack_surface: AttackSurface;
  mitre_tactics: string[];
  mitre_techniques: string[];
  sentinel_tables: string[];
  t1_coverage_pct: { windows: number; linux: number; macos: number };
  t2_coverage_pct: { windows: number; linux: number; macos: number };
  windows_cmd: string;
  linux_macos_cmd: string;
  key_iocs: string[];
  blind_spots: EndpointBlindSpots;
  sentinel_kql: string;
}

export const ENDPOINT_HUNT_PHASES: EndpointHuntPhase[] = [
  {
    phase: 1,
    id: "ETH-P1",
    name: "Process Activity",
    attack_surface: "Endpoint / EDR",
    mitre_tactics: ["Execution", "Defense Evasion"],
    mitre_techniques: ["T1059", "T1036", "T1055"],
    sentinel_tables: ["DeviceProcessEvents", "SecurityEvent", "imProcessCreate"],
    t1_coverage_pct: { windows: 65, linux: 65, macos: 60 },
    t2_coverage_pct: { windows: 80, linux: 80, macos: 75 },
    windows_cmd: `# Read-only Windows Process Hunt (T1/T2): temp-dir binaries, unsigned paths, suspicious parents
Get-CimInstance Win32_Process | Select-Object ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine | Where-Object {
  $_.ExecutablePath -match '\\\\Temp\\\\|\\\\AppData\\\\Local\\\\Temp|\\\\Users\\\\Public\\\\|\\\\ProgramData\\\\' -or
  $_.CommandLine -match 'FromBase64String|-enc\\s|Invoke-Expression|IEX\\s|mshta|rundll32'
} | Format-Table -AutoSize`,
    linux_macos_cmd: `# Read-only Linux/macOS Process Hunt (T1/T2): deleted binaries, temp-dir exec, high-CPU miners
ps auxww | grep -iE '/tmp/|/dev/shm|/var/tmp|xmrig|kinsing|curl.*\\|.*sh|wget.*\\|.*sh' | grep -v grep
# Linux only: running processes whose on-disk binary was deleted (fileless drop)
ls -l /proc/[0-9]*/exe 2>/dev/null | grep '(deleted)'`,
    key_iocs: [
      "Process executing from /tmp, /dev/shm, %TEMP%, or C:\\Users\\Public",
      "Linux /proc/<pid>/exe -> (deleted) binary still resident in memory",
      "Sustained >70% CPU process paired with stratum/mining pool connections",
      "Hidden/masqueraded system binary name running outside /usr/bin or System32",
    ],
    blind_spots: {
      t1_only:
        "T1 cannot inspect other users' /proc/<pid>/cmdline, environment variables, or elevated service command lines.",
      t2_and_native:
        "Native process enumeration is blind to real-time process injection (5–15% coverage) and pure memory-only shellcode (0% coverage).",
      remediation:
        "Enable Defender for Endpoint / Sysmon Event ID 1 + 8/10 or Apple ESF / Linux eBPF telemetry into DeviceProcessEvents.",
    },
    sentinel_kql: `// Phase 1 Sentinel KQL: Temp-Dir Execution & Encoded LOLBin Child Processes
DeviceProcessEvents
| where TimeGenerated > ago(24h)
| where FolderPath has_any ("/tmp/", "/dev/shm/", "\\\\Temp\\\\", "\\\\Users\\\\Public\\\\", "\\\\ProgramData\\\\")
   or ProcessCommandLine has_any ("-enc ", "FromBase64String", "curl ", "wget ", "mshta", "rundll32")
| where InitiatingProcessFileName in~ ("winword.exe", "excel.exe", "powershell.exe", "cmd.exe", "bash", "sh", "zsh", "python3", "w3wp.exe", "nginx")
| project TimeGenerated, DeviceName, AccountName, InitiatingProcessFileName, FileName, FolderPath, ProcessCommandLine
| sort by TimeGenerated desc`,
  },
  {
    phase: 2,
    id: "ETH-P2",
    name: "Network Activity",
    attack_surface: "Endpoint / EDR",
    mitre_tactics: ["Command and Control", "Exfiltration"],
    mitre_techniques: ["T1071", "T1095", "T1572"],
    sentinel_tables: ["DeviceNetworkEvents", "CommonSecurityLog", "imNetworkSession"],
    t1_coverage_pct: { windows: 85, linux: 85, macos: 85 },
    t2_coverage_pct: { windows: 90, linux: 95, macos: 90 },
    windows_cmd: `# Read-only Windows Network Hunt: established outbound connections mapped to owning process
Get-NetTCPConnection -State Established | ForEach-Object {
  $p = Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue
  [PSCustomObject]@{ LocalPort=$_.LocalPort; RemoteIP=$_.RemoteAddress; RemotePort=$_.RemotePort; PID=$_.OwningProcess; Process=$p.ProcessName; Path=$p.Path }
} | Where-Object { $_.RemoteIP -notmatch '^(127\\.|10\\.|192\\.168\\.|::1)' } | Format-Table -AutoSize`,
    linux_macos_cmd: `# Read-only Linux/macOS Network Hunt: shell/interpreter outbound C2 & unusual listeners
ss -tunap 2>/dev/null || lsof -nP -iTCP -sTCP:ESTABLISHED,LISTEN
# Flag interactive shells or scripting runtimes holding outbound sockets
lsof -nP -iTCP -sTCP:ESTABLISHED 2>/dev/null | grep -iE 'bash|sh|zsh|python|perl|nc|ncat|socat|curl|ruby'`,
    key_iocs: [
      "Outbound TCP connections from bash, sh, python, powershell, rundll32, or certutil",
      "Direct-to-IP HTTPS/443 or non-standard C2 ports (4444, 8443, 1337, 3333/stratum)",
      "Unexpected local SOCKS/reverse-tunnel listeners (chisel, frpc, ssh -R, cloudflared)",
    ],
    blind_spots: {
      t1_only:
        "T1 cannot map PIDs/process names for sockets owned by root or SYSTEM (ss -p / lsof omits foreign PIDs).",
      t2_and_native:
        "Point-in-time snapshot misses short-lived periodic C2 beacons (e.g., 60m jitter) and encrypted DNS-over-HTTPS tunneling.",
      remediation:
        "Correlate continuous DeviceNetworkEvents and firewall/proxy CommonSecurityLog with DNS logs in Sentinel.",
    },
    sentinel_kql: `// Phase 2 Sentinel KQL: Scripting Runtime / LOLBin Outbound Connections to Public IPs
DeviceNetworkEvents
| where TimeGenerated > ago(24h)
| where ActionType == "ConnectionSuccess"
| where RemoteIPType == "Public"
| where InitiatingProcessFileName in~ ("powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "bash", "sh", "python3", "curl")
| summarize Connections = count(), DistinctPorts = make_set(RemotePort, 10), Urls = make_set(RemoteUrl, 5) by DeviceName, InitiatingProcessFileName, RemoteIP, bin(TimeGenerated, 1h)
| sort by Connections desc`,
  },
  {
    phase: 3,
    id: "ETH-P3",
    name: "Persistence",
    attack_surface: "Endpoint / EDR",
    mitre_tactics: ["Persistence", "Privilege Escalation"],
    mitre_techniques: ["T1547.001", "T1053", "T1543"],
    sentinel_tables: ["DeviceRegistryEvents", "DeviceFileEvents", "SecurityEvent"],
    t1_coverage_pct: { windows: 75, linux: 80, macos: 80 },
    t2_coverage_pct: { windows: 90, linux: 90, macos: 90 },
    windows_cmd: `# Read-only Windows Persistence Hunt: Run keys, non-Microsoft scheduled tasks, WMI subscriptions
Get-ItemProperty 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run', 'HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run' -ErrorAction SilentlyContinue
Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\\Microsoft\\*' -and $_.State -ne 'Disabled' } | Select-Object TaskName, TaskPath, @{N='Action';E={$_.Actions.Execute + ' ' + $_.Actions.Arguments}}`,
    linux_macos_cmd: `# Read-only Linux/macOS Persistence Hunt: cron, systemd timers, LaunchAgents, SSH authorized_keys
crontab -l 2>/dev/null; ls -la /etc/cron.* /var/spool/cron/crontabs 2>/dev/null
ls -la ~/Library/LaunchAgents /Library/LaunchAgents /Library/LaunchDaemons /etc/systemd/system 2>/dev/null
grep -rnE 'curl|wget|base64|bash -i|/dev/tcp' ~/.bashrc ~/.zshrc /etc/profile /etc/rc.local 2>/dev/null
cat ~/.ssh/authorized_keys 2>/dev/null`,
    key_iocs: [
      "Unsigned or newly modified LaunchAgents/LaunchDaemons or systemd unit files",
      "Scheduled tasks / Run keys invoking powershell -enc, mshta, wscript, or AppData binaries",
      "Unauthorized SSH keys in ~/.ssh/authorized_keys or shell rc backdoors",
      "WMI permanent event subscriptions (EventFilter / CommandLineEventConsumer)",
    ],
    blind_spots: {
      t1_only:
        "T1 cannot inspect other users' crontabs, HKLM SAM/SECURITY hives, or root-owned WMI/systemd/LaunchDaemon plists.",
      t2_and_native:
        "COM hijacking, UEFI/bootkit persistence, and legitimate RMM agent abuse may appear signed and benign without baseline comparison.",
      remediation:
        "Monitor SecurityEvent 4698/7045 and DeviceRegistryEvents/DeviceFileEvents for persistence-path writes in Sentinel.",
    },
    sentinel_kql: `// Phase 3 Sentinel KQL: Registry Run Key, Scheduled Task & Startup Persistence Writes
union isfuzzy=true
(
  DeviceRegistryEvents
  | where TimeGenerated > ago(24h)
  | where ActionType == "RegistryValueSet"
  | where RegistryKey has_any ("\\\\CurrentVersion\\\\Run", "\\\\CurrentVersion\\\\RunOnce", "\\\\Winlogon\\\\Shell", "\\\\Image File Execution Options")
  | project TimeGenerated, DeviceName, InitiatingProcessFileName, Artifact = RegistryKey, Detail = RegistryValueData
),
(
  DeviceFileEvents
  | where TimeGenerated > ago(24h)
  | where ActionType in ("FileCreated", "FileModified")
  | where FolderPath has_any ("/Library/LaunchAgents", "/Library/LaunchDaemons", "/etc/systemd/system", "/etc/cron", "\\\\Start Menu\\\\Programs\\\\Startup")
  | project TimeGenerated, DeviceName, InitiatingProcessFileName, Artifact = FolderPath, Detail = FileName
)
| sort by TimeGenerated desc`,
  },
  {
    phase: 4,
    id: "ETH-P4",
    name: "File Activity",
    attack_surface: "Endpoint / EDR",
    mitre_tactics: ["Defense Evasion", "Collection", "Impact"],
    mitre_techniques: ["T1027", "T1070.004", "T1564.001"],
    sentinel_tables: ["DeviceFileEvents", "imFileEvent"],
    t1_coverage_pct: { windows: 70, linux: 70, macos: 65 },
    t2_coverage_pct: { windows: 80, linux: 85, macos: 75 },
    windows_cmd: `# Read-only Windows File Hunt: recently dropped executables/scripts in user-writable staging dirs
Get-ChildItem -Path "$env:TEMP", "$env:PUBLIC", "C:\\ProgramData" -Recurse -File -ErrorAction SilentlyContinue |
  Where-Object { $_.LastWriteTime -gt (Get-Date).AddDays(-7) -and $_.Extension -match '\\.(exe|dll|ps1|bat|vbs|hta|scr|zip)$' } |
  Select-Object LastWriteTime, Length, FullName | Sort-Object LastWriteTime -Descending | Select-Object -First 40`,
    linux_macos_cmd: `# Read-only Linux/macOS File Hunt: hidden/executable drops in temp dirs, SUID binaries, ld.so.preload
find /tmp /var/tmp /dev/shm -maxdepth 3 -mtime -7 \\( -perm -111 -o -name '.*' \\) -ls 2>/dev/null
cat /etc/ld.so.preload 2>/dev/null
find / -xdev -perm -4000 -mtime -30 -ls 2>/dev/null`,
    key_iocs: [
      "Presence of /etc/ld.so.preload (userland rootkit — marks host output unreliable)",
      "Recently created hidden executables or archives in /tmp, /dev/shm, or C:\\Users\\Public",
      "Unexpected SUID/SGID binaries modified within the last 30 days",
      "Unsigned binaries masquerading with double extensions or system filenames",
    ],
    blind_spots: {
      t1_only:
        "T1 cannot traverse restricted system directories, other users' home folders, or macOS TCC/Full-Disk-Access protected paths.",
      t2_and_native:
        "macOS SIP-protected paths and already-deleted staging payloads leave no on-disk file; timestomping can obscure mtime filters.",
      remediation:
        "Stream real-time DeviceFileEvents with SHA256 hashes and correlate with Sentinel TI / IOC patterns.",
    },
    sentinel_kql: `// Phase 4 Sentinel KQL: Executable / Archive Staging in Writable Temp Directories & Preload Tampering
DeviceFileEvents
| where TimeGenerated > ago(24h)
| where ActionType in ("FileCreated", "FileModified", "FileRenamed")
| where (FolderPath has_any ("/tmp/", "/dev/shm/", "\\\\Temp\\\\", "\\\\Users\\\\Public\\\\") and FileName matches regex @"(?i)\\.(exe|dll|ps1|sh|elf|py|zip|7z|rar)$")
   or FolderPath has "/etc/ld.so.preload"
| project TimeGenerated, DeviceName, InitiatingProcessAccountName, InitiatingProcessFileName, FileName, FolderPath, SHA256
| sort by TimeGenerated desc`,
  },
  {
    phase: 5,
    id: "ETH-P5",
    name: "User & Account Activity",
    attack_surface: "Account Takeover / Identity",
    mitre_tactics: ["Persistence", "Privilege Escalation", "Credential Access"],
    mitre_techniques: ["T1136", "T1098", "T1078"],
    sentinel_tables: ["SecurityEvent", "SigninLogs", "AuditLogs", "Syslog"],
    t1_coverage_pct: { windows: 75, linux: 80, macos: 75 },
    t2_coverage_pct: { windows: 90, linux: 90, macos: 90 },
    windows_cmd: `# Read-only Windows Account Hunt: local admins, recently created users, RDP/logon anomalies
Get-LocalGroupMember -Group "Administrators" | Select-Object Name, ObjectClass, PrincipalSource
Get-LocalUser | Select-Object Name, Enabled, PasswordLastSet, LastLogon
# T2 (Elevated): check Security log for account creation (4720) & admin group additions (4732)
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4720,4732; StartTime=(Get-Date).AddDays(-7)} -ErrorAction SilentlyContinue | Select-Object TimeCreated, Id, Message -First 20`,
    linux_macos_cmd: `# Read-only Linux/macOS Account Hunt: UID 0 clones, sudoers, recent SSH logins
awk -F: '$3 == 0 {print $1, $3, $7}' /etc/passwd
last -n 20 2>/dev/null
# T2 (Elevated): inspect sudoers & auth logs for brute-force / new users
grep -iE 'Accepted|Failed|useradd|usermod|sudo:' /var/log/auth.log /var/log/secure 2>/dev/null | tail -n 40`,
    key_iocs: [
      "Non-root account with UID 0 in /etc/passwd or unexpected local Administrators member",
      "NOPASSWD entries added to /etc/sudoers.d/ or anomalous sudo escalation",
      "Off-hours SSH/RDP logons from unfamiliar ASNs or rapid failed-to-success spray",
    ],
    blind_spots: {
      t1_only:
        "T1 cannot read Windows Security Event Log (4624/4625/4720/4732), /etc/shadow, /etc/sudoers.d, or /var/log/auth.log.",
      t2_and_native:
        "Local host checks cannot see cloud IdP token theft, Entra ID OAuth consent grants, or federated session replay.",
      remediation:
        "Correlate host SecurityEvent/Syslog with cloud SigninLogs and AuditLogs in Microsoft Sentinel.",
    },
    sentinel_kql: `// Phase 5 Sentinel KQL: Local Account Creation & Privileged Group Escalation (4720/4728/4732)
SecurityEvent
| where TimeGenerated > ago(7d)
| where EventID in (4720, 4722, 4728, 4732, 4756)
| project TimeGenerated, Computer, EventID, Activity, SubjectUserName, TargetUserName, TargetSid
| sort by TimeGenerated desc`,
  },
  {
    phase: 6,
    id: "ETH-P6",
    name: "Driver & Kernel Module Activity",
    attack_surface: "Endpoint / EDR",
    mitre_tactics: ["Privilege Escalation", "Defense Evasion"],
    mitre_techniques: ["T1014", "T1068", "T1547.006"],
    sentinel_tables: ["DeviceEvents", "DeviceImageLoadEvents", "SecurityEvent"],
    t1_coverage_pct: { windows: 30, linux: 30, macos: 40 },
    t2_coverage_pct: { windows: 70, linux: 70, macos: 55 },
    windows_cmd: `# Read-only Windows Driver Hunt (BYOVD / unsigned drivers): list third-party kernel drivers
Get-CimInstance Win32_SystemDriver | Where-Object { $_.State -eq 'Running' -and $_.PathName -notlike '*\\Windows\\System32\\drivers\\*' } |
  Select-Object Name, DisplayName, State, StartMode, PathName | Format-Table -AutoSize
# Check Driver Signature Enforcement / Testsigning state (T2)
bcdedit /enum '{current}' 2>$null | Select-String -Pattern 'testsigning|nointegritychecks'`,
    linux_macos_cmd: `# Read-only Linux/macOS Kernel Module Hunt: tainted kernel, out-of-tree modules, macOS SIP/kexts
# Linux
cat /proc/sys/kernel/tainted 2>/dev/null; lsmod 2>/dev/null | head -n 40
# macOS
csrutil status 2>/dev/null; kmutil showloaded --list-only 2>/dev/null | grep -v com.apple | head -n 40`,
    key_iocs: [
      "Windows kernel driver loaded outside System32\\drivers (classic BYOVD staging path)",
      "bcdedit testsigning=Yes or nointegritychecks=Yes enabled",
      "Linux /proc/sys/kernel/tainted non-zero with unsigned/out-of-tree LKM",
      "macOS SIP disabled (csrutil status) or unexpected third-party kext",
    ],
    blind_spots: {
      t1_only:
        "T1 has only 30–40% visibility: cannot run bcdedit, inspect dmesg/kernel ring buffer, or verify driver signatures in restricted paths.",
      t2_and_native:
        "Kernel-mode rootkits (DKOM) can unlink themselves from lsmod and Win32_SystemDriver; requires offline memory forensics or HVCI/Secure Boot attestation.",
      remediation:
        "Enforce HVCI / Microsoft Vulnerable Driver Blocklist and alert on DeviceImageLoadEvents / Event ID 7045 for non-standard driver paths.",
    },
    sentinel_kql: `// Phase 6 Sentinel KQL: Suspicious Driver Load Outside System32\\drivers (BYOVD Indicator)
DeviceEvents
| where TimeGenerated > ago(7d)
| where ActionType in ("DriverLoad", "KernelDriverLoad", "AsrVulnerableSignedDriverBlocked")
   or (ActionType == "ImageLoaded" and FileName endswith ".sys")
| where not(FolderPath has_any ("\\\\Windows\\\\System32\\\\drivers", "\\\\Windows\\\\System32\\\\DriverStore"))
| project TimeGenerated, DeviceName, ActionType, FileName, FolderPath, SHA256, InitiatingProcessFileName
| sort by TimeGenerated desc`,
  },
  {
    phase: 7,
    id: "ETH-P7",
    name: "Script & Command Execution",
    attack_surface: "Endpoint / EDR",
    mitre_tactics: ["Execution", "Defense Evasion"],
    mitre_techniques: ["T1059.001", "T1059.004", "T1059.006"],
    sentinel_tables: ["DeviceProcessEvents", "SecurityEvent", "DeviceEvents"],
    t1_coverage_pct: { windows: 75, linux: 75, macos: 70 },
    t2_coverage_pct: { windows: 85, linux: 85, macos: 80 },
    windows_cmd: `# Read-only Windows Script History Hunt: PowerShell ConsoleHost history & ScriptBlock 4104
Get-Content "$env:APPDATA\\Microsoft\\Windows\\PowerShell\\PSReadLine\\ConsoleHost_history.txt" -ErrorAction SilentlyContinue |
  Select-String -Pattern 'Invoke-|IEX|DownloadString|FromBase64|AMSI|Add-MpPreference|mimikatz|certutil' | Select-Object -Last 30
# T2: Recent PowerShell ScriptBlock logs (Event ID 4104)
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-PowerShell/Operational'; Id=4104; StartTime=(Get-Date).AddDays(-3)} -ErrorAction SilentlyContinue |
  Where-Object { $_.Message -match 'FromBase64String|AmsiUtils|DownloadString|Reflection\\.Assembly' } | Select-Object TimeCreated, Message -First 10`,
    linux_macos_cmd: `# Read-only Linux/macOS Script History Hunt: shell history & inline curl/python/base64 pipelines
grep -niE 'curl.*\\|.*sh|wget.*\\|.*sh|base64 -d|/dev/tcp|python.*-c|osascript|chmod \\+x /tmp' ~/.bash_history ~/.zsh_history 2>/dev/null | tail -n 40`,
    key_iocs: [
      "PowerShell AMSI bypasses (AmsiUtils / amsiInitFailed), DownloadString, or reflective assembly loads",
      "Shell history showing curl|sh, base64 -d | bash, or /dev/tcp reverse shells",
      "osascript privilege-phishing or AppleScript keychain extraction on macOS",
    ],
    blind_spots: {
      t1_only:
        "T1 only sees the current user's shell/PSReadLine history; cannot read other users' histories or auditd/PowerShell Operational logs.",
      t2_and_native:
        "Attackers frequently set HISTFILE=/dev/null, unset HISTFILE, or execute commands via non-interactive APIs that bypass shell history.",
      remediation:
        "Enable PowerShell ScriptBlock Logging (4104), Windows Event 4688 with command-line auditing, and Linux auditd execve forwarding to Sentinel.",
    },
    sentinel_kql: `// Phase 7 Sentinel KQL: Obfuscated PowerShell, AMSI Bypass & Curl-to-Shell Execution
DeviceProcessEvents
| where TimeGenerated > ago(24h)
| where FileName in~ ("powershell.exe", "pwsh.exe", "bash", "sh", "zsh", "python3", "osascript")
| where ProcessCommandLine has_any (
    "FromBase64String", "DownloadString", "AmsiUtils", "amsiInitFailed",
    "Add-MpPreference", "base64 -d", "/dev/tcp/", "| sh", "| bash"
  )
| project TimeGenerated, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
| sort by TimeGenerated desc`,
  },
  {
    phase: 8,
    id: "ETH-P8",
    name: "EDR & Security Tool Status",
    attack_surface: "Endpoint / EDR",
    mitre_tactics: ["Defense Evasion"],
    mitre_techniques: ["T1562.001", "T1562.004", "T1070.001"],
    sentinel_tables: ["DeviceEvents", "SecurityEvent", "DeviceRegistryEvents"],
    t1_coverage_pct: { windows: 90, linux: 90, macos: 90 },
    t2_coverage_pct: { windows: 95, linux: 95, macos: 95 },
    windows_cmd: `# Read-only Windows Security Tool Status: Defender real-time protection, Tamper Protection & exclusions
Get-MpComputerStatus | Select-Object AMServiceEnabled, AntivirusEnabled, RealTimeProtectionEnabled, IsTamperProtected, BehaviorMonitorEnabled
# T2: Inspect Defender exclusion paths/processes (common ransomware pre-staging step)
Get-MpPreference | Select-Object ExclusionPath, ExclusionProcess, ExclusionExtension`,
    linux_macos_cmd: `# Read-only Linux/macOS Security Tool Status: firewall, auditd, EDR daemons, Gatekeeper/SIP
# Linux
systemctl is-active auditd ufw firewalld falcon-sensor mdatp wazuh-agent 2>/dev/null
# macOS
csrutil status 2>/dev/null; spctl --status 2>/dev/null; /usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate 2>/dev/null`,
    key_iocs: [
      "Defender RealTimeProtectionEnabled=False or broad ExclusionPath (C:\\, C:\\Users, %TEMP%)",
      "Event log cleared (SecurityEvent 1102) or auditd/EDR sensor stopped",
      "macOS Gatekeeper (spctl) or SIP disabled on a managed workstation",
    ],
    blind_spots: {
      t1_only:
        "T1 cannot inspect Defender ExclusionPath (restricted to Administrators on modern Windows) or root-only EDR tamper logs.",
      t2_and_native:
        "EDR-silencing via kernel callbacks or firewall-blocking sensor telemetry egress may show the service as 'Running' while telemetry is blind.",
      remediation:
        "Monitor Defender/EDR heartbeat gaps in Sentinel Heartbeat/DeviceInfo and alert on SecurityEvent 1102 and MpPreference tampering.",
    },
    sentinel_kql: `// Phase 8 Sentinel KQL: Security Tool Tampering, Defender Exclusion Abuse & Audit Log Clearing
union isfuzzy=true
(
  SecurityEvent
  | where TimeGenerated > ago(24h)
  | where EventID in (1102, 5001, 5007) // Audit log cleared, Defender RTP disabled, Defender config changed
  | project TimeGenerated, DeviceName = Computer, EventType = tostring(EventID), Actor = SubjectUserName, Detail = Activity
),
(
  DeviceProcessEvents
  | where TimeGenerated > ago(24h)
  | where ProcessCommandLine has_any ("Add-MpPreference", "DisableRealtimeMonitoring", "systemctl stop falcon", "systemctl stop mdatp", "spctl --master-disable", "wevtutil cl")
  | project TimeGenerated, DeviceName, EventType = "DefenseEvasionCmd", Actor = AccountName, Detail = ProcessCommandLine
)
| sort by TimeGenerated desc`,
  },
];

// ----------------------------------------------------------------------------
// 3. Client-Side Offline Burp / Header-Harvest Triage Engine
//    (`burpsuite-project-parser` + `external-enumeration` + `free-triager`)
// ----------------------------------------------------------------------------

export interface TriagedFinding {
  id: string;
  source_kind: "burp-audit" | "burp-proxy" | "external-enum-jsonl";
  title: string;
  target: string;
  impact_severity: TriageSeverity;
  confidence: TriageConfidence;
  verdict: TriageVerdict;
  is_tentative_noise: boolean;
  attack_surface: AttackSurface;
  mitre_techniques: string[];
  signals: string[];
  extracted_tenant_id?: string;
  evidence_excerpt: string;
  rationale: string;
  recommended_sentinel_tables: string[];
  sentinel_kql: string;
  next_action: string;
}

export interface ArtifactTriageSummary {
  actionable: number;
  needs_verification: number;
  needs_information: number;
  noise_filtered: number;
  tentative_flagged: number;
  by_severity: Record<TriageSeverity, number>;
  by_confidence: Record<TriageConfidence, number>;
  by_attack_surface: Record<string, number>;
  recommended_sentinel_tables: string[];
  extracted_tenant_ids: string[];
}

export interface ArtifactTriageResult {
  input_format:
    | "burp-audit"
    | "burp-proxy"
    | "external-enum-jsonl"
    | "mixed"
    | "unknown";
  total_lines: number;
  parsed_records: number;
  parse_errors: number;
  deduplicated_count: number;
  truncated_bodies: number;
  summary: ArtifactTriageSummary;
  findings: TriagedFinding[];
}

const MAX_BODY_CHARS = 1000;
const TENANT_UUID_REGEX =
  /tenantId=([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})/i;

function normalizeSeverity(raw: unknown): TriageSeverity {
  const s = String(raw || "").trim().toLowerCase();
  if (s === "critical") return "Critical";
  if (s === "high") return "High";
  if (s === "medium") return "Medium";
  if (s === "low") return "Low";
  return "Info";
}

function normalizeConfidence(raw: unknown): TriageConfidence {
  const c = String(raw || "").trim().toLowerCase();
  if (c === "certain") return "Certain";
  if (c === "firm") return "Firm";
  return "Tentative";
}

function computeVerdict(
  severity: TriageSeverity,
  confidence: TriageConfidence,
  hasConcreteEvidence: boolean
): TriageVerdict {
  if (!hasConcreteEvidence) return "needs_information";
  if (confidence === "Tentative") {
    if (severity === "Critical" || severity === "High") {
      return "needs_verification";
    }
    return "noise_filtered";
  }
  if (severity === "Critical" || severity === "High") {
    return "actionable";
  }
  if (severity === "Medium" && confidence === "Certain") {
    return "actionable";
  }
  if (severity === "Medium") {
    return "needs_verification";
  }
  return "noise_filtered";
}

function severityRank(s: TriageSeverity): number {
  switch (s) {
    case "Critical":
      return 5;
    case "High":
      return 4;
    case "Medium":
      return 3;
    case "Low":
      return 2;
    default:
      return 1;
  }
}

function confidenceRank(c: TriageConfidence): number {
  switch (c) {
    case "Certain":
      return 3;
    case "Firm":
      return 2;
    default:
      return 1;
  }
}

function verdictRank(v: TriageVerdict): number {
  switch (v) {
    case "actionable":
      return 4;
    case "needs_verification":
      return 3;
    case "needs_information":
      return 2;
    default:
      return 1;
  }
}

function extractHost(target: string): string {
  try {
    if (target.startsWith("http://") || target.startsWith("https://")) {
      return new URL(target).hostname;
    }
  } catch {
    // Fallback to string split below
  }
  return target.replace(/^https?:\/\//, "").split(/[/:?]/)[0] || target;
}

function buildFindingKql(
  target: string,
  tables: string[],
  signals: string[],
  tenantId?: string
): string {
  const host = escapeKqlString(extractHost(target));
  if (tenantId) {
    const safeTenant = escapeKqlString(tenantId);
    return `// Sentinel Counter-Detection: Post-Tenant-Leak Entra ID Sign-in & Spray Monitoring
SigninLogs
| where TimeGenerated > ago(24h)
| where AADTenantId == "${safeTenant}" or ResourceTenantId == "${safeTenant}"
| where ResultType != "0"
| summarize FailedSignIns = count(), DistinctUsers = dcount(UserPrincipalName), ErrorCodes = make_set(ResultType, 10) by IPAddress, AppDisplayName, bin(TimeGenerated, 15m)
| where FailedSignIns >= 5
| sort by FailedSignIns desc`;
  }

  const hasAiPath = signals.some((s) =>
    /\/mcp|\/sse|validate\/code|graphql|ollama/i.test(s)
  );
  if (hasAiPath) {
    return `// Sentinel Counter-Detection: High-Risk API / AI / MCP Endpoint Exploitation Attempts
union isfuzzy=true W3CIISLog, CommonSecurityLog, imWebSession
| where TimeGenerated > ago(24h)
| where tostring(coalesce(csUriStem, RequestURL, Url)) has_any ("/mcp", "/sse", "/api/v1/validate/code", "/graphql", "/ollama/api")
   or tostring(coalesce(sSiteName, DestinationHostName, DstHostname)) has "${host}"
| summarize Hits = count(), DistinctPaths = make_set(tostring(coalesce(csUriStem, RequestURL, Url)), 10) by SourceIP = tostring(coalesce(cIP, SourceIP, SrcIpAddr)), bin(TimeGenerated, 15m)
| sort by Hits desc`;
  }

  const primaryTable = tables[0] || "CommonSecurityLog";
  if (primaryTable === "W3CIISLog") {
    return `// Sentinel Counter-Detection: Web Application Exposure & Origin Access Anomaly
W3CIISLog
| where TimeGenerated > ago(24h)
| where csHost has "${host}" or sSiteName has "${host}"
| summarize Requests = count(), StatusCodes = make_set(scStatus, 10), SampleUris = make_set(csUriStem, 10) by cIP, bin(TimeGenerated, 15m)
| where Requests >= 20
| sort by Requests desc`;
  }

  return `// Sentinel Counter-Detection: Edge / Origin Exposure & Recon Telemetry for ${host}
CommonSecurityLog
| where TimeGenerated > ago(24h)
| where DestinationHostName has "${host}" or RequestURL has "${host}"
| summarize Requests = count(), SampleUrls = make_set(RequestURL, 10) by SourceIP, DestinationHostName, bin(TimeGenerated, 15m)
| where Requests >= 10
| sort by Requests desc`;
}

function classifyAttackSurfaceAndTables(
  text: string,
  hasTenantLeak: boolean
): {
  attack_surface: AttackSurface;
  tables: string[];
  mitre_techniques: string[];
} {
  const lower = text.toLowerCase();
  if (
    hasTenantLeak ||
    /tenantid=|myapps\.microsoft\.com|okta\.com|oauth|jwt|session|auth0|openid/i.test(
      lower
    )
  ) {
    return {
      attack_surface: "Account Takeover / Identity",
      tables: ["SigninLogs", "AuditLogs", "CommonSecurityLog"],
      mitre_techniques: ["T1589.001", "T1078"],
    };
  }
  if (
    /\/mcp|\/sse|\/api\/v1\/validate\/code|graphql|ollama|cors|access-control-allow-origin|gunicorn|unicorn|\/api\/|\/v1\//i.test(
      lower
    )
  ) {
    return {
      attack_surface: "API / LLM Endpoint",
      tables: ["W3CIISLog", "CommonSecurityLog", "imWebSession"],
      mitre_techniques: ["T1190", "T1059"],
    };
  }
  if (
    /525|cloudfront|cloudflare|dana-na|fortinet|pan-os|vpn|ssl|tls|dual cdn/i.test(
      lower
    )
  ) {
    return {
      attack_surface: "Edge Appliance / VPN",
      tables: ["CommonSecurityLog", "AzureDiagnostics", "imWebSession"],
      mitre_techniques: ["T1190", "T1592.004"],
    };
  }
  if (/s3\.amazonaws|aliyuncs\.com|oraclecloud|storage\.googleapis|bucket/i.test(lower)) {
    return {
      attack_surface: "Cloud Control Plane",
      tables: ["AWSCloudTrail", "AzureDiagnostics", "CommonSecurityLog"],
      mitre_techniques: ["T1530", "T1580"],
    };
  }
  return {
    attack_surface: "API / LLM Endpoint",
    tables: ["W3CIISLog", "CommonSecurityLog", "imWebSession"],
    mitre_techniques: ["T1190"],
  };
}

function parseInputRecords(rawText: string): {
  records: Record<string, unknown>[];
  totalLines: number;
  parseErrors: number;
} {
  const trimmed = rawText.trim();
  if (!trimmed) {
    return { records: [], totalLines: 0, parseErrors: 0 };
  }

  // Support pasted JSON array as well as NDJSON/JSONL
  if (trimmed.startsWith("[")) {
    try {
      const parsed = JSON.parse(trimmed);
      if (Array.isArray(parsed)) {
        const objs = parsed.filter(
          (item): item is Record<string, unknown> =>
            typeof item === "object" && item !== null && !Array.isArray(item)
        );
        return {
          records: objs,
          totalLines: parsed.length,
          parseErrors: parsed.length - objs.length,
        };
      }
    } catch {
      // Fall through to line-by-line NDJSON parsing
    }
  }

  const lines = trimmed
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.length > 0);

  const records: Record<string, unknown>[] = [];
  let parseErrors = 0;

  for (const line of lines) {
    try {
      const obj = JSON.parse(line);
      if (typeof obj === "object" && obj !== null && !Array.isArray(obj)) {
        records.push(obj as Record<string, unknown>);
      } else {
        parseErrors += 1;
      }
    } catch {
      parseErrors += 1;
    }
  }

  return { records, totalLines: lines.length, parseErrors };
}

/**
 * Offline client-side triage engine for Burp Suite NDJSON (`auditItems` / `proxyHistory`)
 * and `external-enumeration` Phase 4 header-harvest JSONL.
 * Applies `burpsuite-project-parser` body truncation & Severity x Confidence filtering
 * plus `free-triager` prior-art deduplication and separated impact/confidence verdicts.
 */
export function triageArtifactText(rawText: string): ArtifactTriageResult {
  const { records, totalLines, parseErrors } = parseInputRecords(rawText);

  const findings: TriagedFinding[] = [];
  const seenPriorArt = new Set<string>();
  const sourceKinds = new Set<
    "burp-audit" | "burp-proxy" | "external-enum-jsonl"
  >();
  let deduplicatedCount = 0;
  let truncatedBodies = 0;

  const pushFinding = (dedupKey: string, finding: TriagedFinding) => {
    if (seenPriorArt.has(dedupKey)) {
      deduplicatedCount += 1;
      return;
    }
    seenPriorArt.add(dedupKey);
    findings.push(finding);
  };

  records.forEach((rec, idx) => {
    // Enforce burpsuite-project-parser hard 1,000-char body truncation rule
    let bodyText = "";
    const rawBody =
      typeof rec.body === "string"
        ? rec.body
        : typeof (rec.response as Record<string, unknown> | undefined)?.body ===
          "string"
        ? String((rec.response as Record<string, unknown>).body)
        : "";
    if (rawBody.length > MAX_BODY_CHARS) {
      bodyText = `${rawBody.slice(0, MAX_BODY_CHARS)}...[TRUNCATED]`;
      truncatedBodies += 1;
    } else {
      bodyText = rawBody;
    }

    // ------------------------------------------------------------------
    // Case A: Burp `auditItems` record ({ name, severity, confidence, url, host })
    // ------------------------------------------------------------------
    if (
      typeof rec.name === "string" &&
      (typeof rec.severity === "string" || typeof rec.confidence === "string")
    ) {
      sourceKinds.add("burp-audit");
      const name = rec.name.trim();
      const target = String(
        rec.url ||
          (rec.host
            ? `${rec.protocol || "https"}://${rec.host}${
                rec.port ? `:${rec.port}` : ""
              }`
            : "unknown-target")
      );
      let severity = normalizeSeverity(rec.severity);
      const confidence = normalizeConfidence(rec.confidence);
      const signals: string[] = [
        `Burp AuditItem (${severity} × ${confidence})`,
      ];

      const combined = `${name} ${target} ${bodyText}`;
      const tenantMatch = combined.match(TENANT_UUID_REGEX);
      const extractedTenantId = tenantMatch ? tenantMatch[1] : undefined;

      if (/\/api\/v1\/validate\/code/i.test(combined)) {
        severity = "Critical";
        signals.push("Langflow /api/v1/validate/code RCE path (CVE-2025-3248)");
      }
      if (/\/mcp\b|\/sse\b/i.test(combined)) {
        signals.push("Exposed MCP / SSE agentic endpoint");
      }
      if (/graphql|__schema|introspection/i.test(combined)) {
        signals.push("GraphQL Introspection / Schema Exposure");
      }
      if (/access-control-allow-origin:\s*\*|open cors|cross-origin/i.test(combined)) {
        signals.push("Open CORS (ACAO: *)");
      }
      if (extractedTenantId) {
        signals.push(`Azure AD tenantId=${extractedTenantId}`);
      }

      const isTentativeNoise = confidence === "Tentative";
      const hasEvidence = target !== "unknown-target" && name.length > 0;
      const verdict = computeVerdict(severity, confidence, hasEvidence);
      const { attack_surface, tables, mitre_techniques } =
        classifyAttackSurfaceAndTables(combined, Boolean(extractedTenantId));

      const rationale =
        confidence === "Tentative"
          ? `Flagged as Tentative (${severity} impact, Tentative confidence). Per burpsuite-project-parser & free-triager rubric, do not escalate or report on severity alone without manual PoC verification.`
          : `Decoupled ${severity} impact with ${confidence} confidence on ${extractHost(
              target
            )}. Cross-linked to ${tables.join(", ")} for Sentinel verification.`;

      pushFinding(`audit::${name.toLowerCase()}::${target.toLowerCase()}`, {
        id: `TRIAGE-AUD-${String(idx + 1).padStart(3, "0")}`,
        source_kind: "burp-audit",
        title: name,
        target,
        impact_severity: severity,
        confidence,
        verdict,
        is_tentative_noise: isTentativeNoise,
        attack_surface,
        mitre_techniques,
        signals,
        extracted_tenant_id: extractedTenantId,
        evidence_excerpt: bodyText
          ? `${target} | ${bodyText.slice(0, 180)}`
          : `${target} (${severity} / ${confidence})`,
        rationale,
        recommended_sentinel_tables: tables,
        sentinel_kql: buildFindingKql(target, tables, signals, extractedTenantId),
        next_action:
          verdict === "actionable"
            ? "Validate exploitability in authorized scope & deploy/verify the Sentinel KQL detection."
            : verdict === "needs_verification"
            ? "Manually replay request in Burp Repeater to confirm before escalating (Tentative/Firm gate)."
            : "Retain in triage ledger as low-priority/noise unless chained with higher-impact finding.",
      });
      return;
    }

    // ------------------------------------------------------------------
    // Case B: `external-enumeration` header-harvest JSONL OR Burp proxy/header record
    // ------------------------------------------------------------------
    const isExternalEnum = typeof rec.subdomain === "string";
    const sourceKind: "burp-proxy" | "external-enum-jsonl" = isExternalEnum
      ? "external-enum-jsonl"
      : "burp-proxy";
    sourceKinds.add(sourceKind);

    const target = String(
      rec.url ||
        (rec.request as Record<string, unknown> | undefined)?.url ||
        (rec.subdomain ? `https://${rec.subdomain}` : "") ||
        rec.host ||
        "unknown-target"
    );

    // Flatten headers from either top-level JSONL keys, `header`, `headers`, or `response.headers`
    const headerMap: Record<string, string> = {};
    for (const [k, v] of Object.entries(rec)) {
      if (typeof v === "string" || typeof v === "number") {
        headerMap[k.toLowerCase()] = String(v);
      }
    }
    const headerBlobs = [
      typeof rec.header === "string" ? rec.header : "",
      typeof rec.headers === "string" ? rec.headers : "",
      typeof (rec.response as Record<string, unknown> | undefined)?.headers ===
      "string"
        ? String((rec.response as Record<string, unknown>).headers)
        : "",
    ].filter(Boolean);

    for (const blob of headerBlobs) {
      for (const line of blob.split(/\r?\n/)) {
        const sep = line.indexOf(":");
        if (sep > 0) {
          const hk = line.slice(0, sep).trim().toLowerCase();
          const hv = line.slice(sep + 1).trim();
          headerMap[hk] = hv;
        }
      }
    }

    const status = String(
      headerMap.status ||
        (rec.response as Record<string, unknown> | undefined)?.status ||
        ""
    ).trim();
    const server = (headerMap.server || "").toLowerCase();
    const acao = (headerMap["access-control-allow-origin"] || "").trim();
    const acac = (headerMap["access-control-allow-credentials"] || "").trim().toLowerCase();
    const via = headerMap.via || "";
    const cfPop = headerMap["x-amz-cf-pop"] || "";
    const location = headerMap.location || "";
    const combinedBlob = `${target} ${JSON.stringify(headerMap)} ${bodyText}`;

    const signals: string[] = [];
    let severity: TriageSeverity = "Info";
    let confidence: TriageConfidence = "Firm";
    let title = `HTTP Surface Observation (${extractHost(target)})`;

    // High-signal exposure checks (external-enumeration Phase 10 + AI/API paths)
    if (/\/api\/v1\/validate\/code/i.test(combinedBlob)) {
      signals.push("Langflow /api/v1/validate/code endpoint (CVE-2025-3248)");
      severity = "Critical";
      confidence = "Certain";
      title = "Exposed Langflow /api/v1/validate/code RCE Endpoint";
    }

    if (/\/mcp\b|\/sse\b/i.test(target) || /text\/event-stream/i.test(headerMap["content-type"] || "")) {
      signals.push("Exposed /mcp or /sse agentic streaming endpoint");
      if (severityRank("High") > severityRank(severity)) {
        severity = "High";
        confidence = "Firm";
        title = "Exposed MCP / SSE Agentic Endpoint";
      }
    }

    if (
      /\/graphql/i.test(target) &&
      (/__schema|__type|introspection/i.test(combinedBlob) || status === "200")
    ) {
      signals.push("GraphQL Introspection Enabled");
      if (severityRank("Medium") > severityRank(severity)) {
        severity = "Medium";
        confidence = /__schema|__type/i.test(combinedBlob) ? "Certain" : "Firm";
        title = "GraphQL Introspection Endpoint Exposed";
      }
    }

    if (acao === "*") {
      signals.push(
        acac === "true"
          ? "Open CORS (ACAO: * with Allow-Credentials: true)"
          : "Open CORS (access-control-allow-origin: *)"
      );
      const corsSev: TriageSeverity = acac === "true" ? "High" : "Medium";
      if (severityRank(corsSev) > severityRank(severity)) {
        severity = corsSev;
        confidence = "Certain";
        title = "Open CORS Policy (ACAO: *)";
      }
    }

    if (status === "525") {
      signals.push("HTTP 525 SSL Handshake Failure (origin TLS misconfig behind Cloudflare)");
      if (severityRank("Medium") > severityRank(severity)) {
        severity = "Medium";
        confidence = "Certain";
        title = "Cloudflare HTTP 525 Origin SSL Handshake Failure";
      }
    }

    if (
      (server.includes("gunicorn") || server.includes("unicorn")) &&
      !server.includes("cloudflare")
    ) {
      signals.push(`Direct backend exposure (server: ${headerMap.server}, no WAF/CDN)`);
      if (severityRank("High") > severityRank(severity)) {
        severity = "High";
        confidence = "Certain";
        title = `Direct Exposed Python WSGI Backend (${headerMap.server})`;
      }
    }

    const tenantMatch = `${location} ${target} ${bodyText}`.match(TENANT_UUID_REGEX);
    const extractedTenantId = tenantMatch ? tenantMatch[1] : undefined;
    if (extractedTenantId) {
      signals.push(`Leaked Azure AD tenantId=${extractedTenantId}`);
      if (severityRank("Medium") > severityRank(severity)) {
        severity = "Medium";
        confidence = "Certain";
        title = "Azure AD Tenant ID Disclosed in SSO Redirect";
      }
    }

    if (
      server.includes("cloudflare") &&
      (/cloudfront\.net/i.test(via) || Boolean(cfPop))
    ) {
      signals.push(
        `Dual CDN architecture (Cloudflare + CloudFront${cfPop ? ` PoP ${cfPop}` : ""})`
      );
      if (severity === "Info") {
        severity = "Low";
        confidence = "Certain";
        title = "Dual-CDN Architecture Confirmed (Cloudflare + CloudFront)";
      }
    }

    // If no high-signal finding fired, record as low/info hygiene observation or needs_information
    if (signals.length === 0) {
      const hasAnyHeader = Object.keys(headerMap).length > 1;
      const verdict: TriageVerdict = hasAnyHeader
        ? "noise_filtered"
        : "needs_information";
      const { attack_surface, tables, mitre_techniques } =
        classifyAttackSurfaceAndTables(combinedBlob, false);
      pushFinding(`obs::${target.toLowerCase()}::${status}`, {
        id: `TRIAGE-OBS-${String(idx + 1).padStart(3, "0")}`,
        source_kind: sourceKind,
        title: `Baseline HTTP Record (${extractHost(target)})`,
        target,
        impact_severity: "Info",
        confidence: hasAnyHeader ? "Firm" : "Tentative",
        verdict,
        is_tentative_noise: !hasAnyHeader,
        attack_surface,
        mitre_techniques,
        signals: [status ? `HTTP ${status}` : "No high-signal exposure markers"],
        evidence_excerpt: `${target}${status ? ` [HTTP ${status}]` : ""}${
          headerMap.server ? ` server=${headerMap.server}` : ""
        }`,
        rationale: hasAnyHeader
          ? "No high-signal exposure markers detected; retained for attack-surface inventory."
          : "Insufficient header/body telemetry to classify (free-triager needs_information gate).",
        recommended_sentinel_tables: tables,
        sentinel_kql: buildFindingKql(target, tables, []),
        next_action: hasAnyHeader
          ? "Archive in baseline ASM inventory."
          : "Re-harvest full response headers with curl -D - or Burp proxyHistory.response.headers.",
      });
      return;
    }

    const { attack_surface, tables, mitre_techniques } =
      classifyAttackSurfaceAndTables(
        `${title} ${signals.join(" ")} ${combinedBlob}`,
        Boolean(extractedTenantId)
      );
    const verdict = computeVerdict(severity, confidence, true);

    pushFinding(`sig::${target.toLowerCase()}::${signals.sort().join("|")}`, {
      id: `TRIAGE-SIG-${String(idx + 1).padStart(3, "0")}`,
      source_kind: sourceKind,
      title,
      target,
      impact_severity: severity,
      confidence,
      verdict,
      is_tentative_noise: false,
      attack_surface,
      mitre_techniques,
      signals,
      extracted_tenant_id: extractedTenantId,
      evidence_excerpt: [
        target,
        status ? `HTTP ${status}` : "",
        headerMap.server ? `server: ${headerMap.server}` : "",
        acao ? `ACAO: ${acao}` : "",
        cfPop ? `x-amz-cf-pop: ${cfPop}` : "",
        extractedTenantId ? `tenantId=${extractedTenantId}` : "",
      ]
        .filter(Boolean)
        .join(" | "),
      rationale: `Auto-flagged ${signals.length} high-signal indicator(s) under ${attack_surface} (${severity} impact × ${confidence} confidence). Recommended Sentinel tables: ${tables.join(
        ", "
      )}.`,
      recommended_sentinel_tables: tables,
      sentinel_kql: buildFindingKql(target, tables, signals, extractedTenantId),
      next_action:
        verdict === "actionable"
          ? "Verify authorization scope, remediate origin/header exposure, and validate Sentinel KQL alerting."
          : "Confirm exposure impact against live target scope before opening a formal ticket.",
    });
  });

  // Sort findings: actionable first, then severity, then confidence
  findings.sort((a, b) => {
    const vDiff = verdictRank(b.verdict) - verdictRank(a.verdict);
    if (vDiff !== 0) return vDiff;
    const sDiff = severityRank(b.impact_severity) - severityRank(a.impact_severity);
    if (sDiff !== 0) return sDiff;
    return confidenceRank(b.confidence) - confidenceRank(a.confidence);
  });

  const bySeverity: Record<TriageSeverity, number> = {
    Critical: 0,
    High: 0,
    Medium: 0,
    Low: 0,
    Info: 0,
  };
  const byConfidence: Record<TriageConfidence, number> = {
    Certain: 0,
    Firm: 0,
    Tentative: 0,
  };
  const byAttackSurface: Record<string, number> = {};
  const tableSet = new Set<string>();
  const tenantSet = new Set<string>();

  let actionable = 0;
  let needsVerification = 0;
  let needsInformation = 0;
  let noiseFiltered = 0;
  let tentativeFlagged = 0;

  for (const f of findings) {
    bySeverity[f.impact_severity] += 1;
    byConfidence[f.confidence] += 1;
    byAttackSurface[f.attack_surface] =
      (byAttackSurface[f.attack_surface] || 0) + 1;
    for (const t of f.recommended_sentinel_tables) tableSet.add(t);
    if (f.extracted_tenant_id) tenantSet.add(f.extracted_tenant_id);
    if (f.is_tentative_noise) tentativeFlagged += 1;

    if (f.verdict === "actionable") actionable += 1;
    else if (f.verdict === "needs_verification") needsVerification += 1;
    else if (f.verdict === "needs_information") needsInformation += 1;
    else noiseFiltered += 1;
  }

  let inputFormat: ArtifactTriageResult["input_format"] = "unknown";
  if (sourceKinds.size > 1) {
    inputFormat = "mixed";
  } else if (sourceKinds.size === 1) {
    inputFormat = Array.from(sourceKinds)[0];
  }

  return {
    input_format: inputFormat,
    total_lines: totalLines,
    parsed_records: records.length,
    parse_errors: parseErrors,
    deduplicated_count: deduplicatedCount,
    truncated_bodies: truncatedBodies,
    summary: {
      actionable,
      needs_verification: needsVerification,
      needs_information: needsInformation,
      noise_filtered: noiseFiltered,
      tentative_flagged: tentativeFlagged,
      by_severity: bySeverity,
      by_confidence: byConfidence,
      by_attack_surface: byAttackSurface,
      recommended_sentinel_tables: Array.from(tableSet),
      extracted_tenant_ids: Array.from(tenantSet),
    },
    findings,
  };
}

/**
 * Sample mixed Burp Suite `auditItems` + `external-enumeration` Phase 4 header-harvest NDJSON
 * so SOC analysts can test the Offline Artifact Triage Engine immediately with one click.
 */
export const SAMPLE_BURP_NDJSON = [
  JSON.stringify({
    name: "Unauthenticated Python Code Validation Endpoint (Langflow CVE-2025-3248)",
    severity: "High",
    confidence: "Certain",
    host: "ai-flow.apac-fin.example",
    port: 443,
    protocol: "https",
    url: "https://ai-flow.apac-fin.example/api/v1/validate/code",
  }),
  JSON.stringify({
    name: "Exposed Model Context Protocol (MCP) SSE Transport",
    severity: "High",
    confidence: "Firm",
    host: "agents.apac-fin.example",
    port: 443,
    protocol: "https",
    url: "https://agents.apac-fin.example/mcp/sse",
  }),
  JSON.stringify({
    name: "GraphQL Introspection Enabled (__schema accessible)",
    severity: "Medium",
    confidence: "Certain",
    host: "api.apac-fin.example",
    port: 443,
    protocol: "https",
    url: "https://api.apac-fin.example/graphql",
  }),
  JSON.stringify({
    name: "SQL Injection (Time-Based Heuristic)",
    severity: "High",
    confidence: "Tentative",
    host: "portal.apac-fin.example",
    port: 443,
    protocol: "https",
    url: "https://portal.apac-fin.example/search?q=test",
  }),
  JSON.stringify({
    subdomain: "ml-origin.apac-fin.example",
    status: "200",
    ip: "203.0.113.42",
    server: "gunicorn/21.2.0",
    "access-control-allow-origin": "*",
    "access-control-allow-credentials": "true",
    "content-type": "application/json",
  }),
  JSON.stringify({
    subdomain: "sso.apac-fin.example",
    status: "302",
    ip: "198.51.100.18",
    server: "cloudflare",
    location:
      "https://launcher.myapps.microsoft.com/api/signin/a1b2c3d4-0000-4000-8000-111122223333?tenantId=72f988bf-86f1-41af-91ab-2d7cd011db47",
  }),
  JSON.stringify({
    subdomain: "legacy-vpn.apac-fin.example",
    status: "525",
    ip: "198.51.100.25",
    server: "cloudflare",
  }),
  JSON.stringify({
    subdomain: "app.apac-fin.example",
    status: "200",
    ip: "104.18.12.90",
    server: "cloudflare",
    via: "1.1 d3f4a5b6c7d8e9.cloudfront.net (CloudFront)",
    "x-amz-cf-pop": "HKG62-C1",
    "x-cache": "Miss from cloudfront",
  }),
].join("\n");
