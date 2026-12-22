import "maplibre-gl/dist/maplibre-gl.css";
import "./styles.css";
import maplibregl from "maplibre-gl";
import { APAC_COORDS, type BootstrapPayload, type Incident } from "./types.js";
import { SAMPLE_BOOTSTRAP } from "./data/sample-incidents.js";
import { SENTINEL_KQL_DETECTIONS, type KqlDetection } from "./data/kql-detections.js";
import { FALLBACK_IOC_STREAM, type IocEntry, type IocStreamPayload } from "./data/ioc-patterns.js";
import {
  buildScopedReconPlaybook,
  ENDPOINT_HUNT_PHASES,
  SAMPLE_BURP_NDJSON,
  triageArtifactText,
} from "./data/purple-playbooks.js";

interface TableBundle {
  table: string;
  rule_count: number;
  rule_ids: string[];
  mitre_techniques: string[];
  linked_cve_count: number;
  kql: string;
}

const PAGE_SIZE = 25;

const ctx: {
  payload: BootstrapPayload;
  kqlRules: KqlDetection[];
  mergedByTable: TableBundle[];
  iocStream: IocStreamPayload;
  activeTab: "home" | "aiops" | "map" | "kql" | "ioc" | "actors" | "purple";
  kqlViewMode: "rules" | "tables";
  iocSubTab: "full" | "shodan" | "patterns" | "skills";
  purpleSubTab: "recon" | "endpoint" | "triage";
  aiOpsInput: string;
  aiOpsLog: Array<{ cmd: string; out: string }>;
  reconDomain: string;
  reconOrg: string;
  reconAsn: string;
  triageInput: string;
  activeRegion: string;
  activeIncidentSurface: string;
  kqlSearch: string;
  kqlNewOnly: boolean;
  activeKqlPlatform: string;
  activeKqlSurface: string;
  activeKqlFamily: string;
  activeKqlTable: string;
  kqlPage: number;
  iocSearch: string;
  activeIocType: string;
  activeIocSurface: string;
  actorSearch: string;
  map: maplibregl.Map | null;
  markers: maplibregl.Marker[];
} = {
  payload: SAMPLE_BOOTSTRAP,
  kqlRules: SENTINEL_KQL_DETECTIONS,
  mergedByTable: [],
  iocStream: FALLBACK_IOC_STREAM,
  activeTab: "home",
  kqlViewMode: "rules",
  iocSubTab: "full",
  purpleSubTab: "recon",
  aiOpsInput: "",
  aiOpsLog: [{ cmd: "help", out: "Commands: status | tasks | gaps | loops | proposals | kql <term> | ioc <term>" }],
  reconDomain: "example.com.hk",
  reconOrg: "APAC Corp",
  reconAsn: "AS4515",
  triageInput: SAMPLE_BURP_NDJSON,
  activeRegion: "ALL",
  activeIncidentSurface: "ALL",
  kqlSearch: "",
  kqlNewOnly: false,
  activeKqlPlatform: "ALL",
  activeKqlSurface: "ALL",
  activeKqlFamily: "ALL",
  activeKqlTable: "ALL",
  kqlPage: 1,
  iocSearch: "",
  activeIocType: "ALL",
  activeIocSurface: "ALL",
  actorSearch: "",
  map: null,
  markers: [],
};

const analysisWorker = new Worker(new URL("./workers/analysis.worker.ts", import.meta.url), {
  type: "module",
});

function esc(s: string): string {
  return String(s || "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

function copyText(text: string, btn?: HTMLElement | null, doneLabel = "Copied!") {
  navigator.clipboard.writeText(text);
  if (btn) {
    const prev = btn.textContent;
    btn.textContent = doneLabel;
    setTimeout(() => { btn.textContent = prev; }, 1600);
  }
}

function downloadFile(filename: string, content: string, mime = "text/plain;charset=utf-8") {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

async function hydrateBootstrap(): Promise<BootstrapPayload> {
  const bust = `?v=${Math.floor(Date.now() / 60000)}`;
  for (const endpoint of ["/api/bootstrap", `./bootstrap.json${bust}`]) {
    try {
      const res = await fetch(endpoint, { cache: "no-store" });
      if (res.ok) {
        const data = (await res.json()) as BootstrapPayload;
        if (Array.isArray(data?.incidents) && data.incidents.length > 0) return data;
      }
    } catch {
      // fallback
    }
  }
  return SAMPLE_BOOTSTRAP;
}

async function hydrateKqlStream(): Promise<{ detections: KqlDetection[]; merged_by_table: TableBundle[] }> {
  const bust = `?v=${Math.floor(Date.now() / 60000)}`;
  for (const endpoint of [`./kql-stream.json${bust}`, "/api/kql"]) {
    try {
      const res = await fetch(endpoint, { cache: "no-store" });
      if (res.ok) {
        const data = (await res.json()) as { detections?: KqlDetection[]; merged_by_table?: TableBundle[] };
        if (Array.isArray(data?.detections) && data.detections.length > 0) {
          return { detections: data.detections, merged_by_table: data.merged_by_table || [] };
        }
      }
    } catch {
      // fallback
    }
  }
  return { detections: SENTINEL_KQL_DETECTIONS, merged_by_table: [] };
}

async function hydrateIocStream(): Promise<IocStreamPayload> {
  const bust = `?v=${Math.floor(Date.now() / 60000)}`;
  try {
    const res = await fetch(`./ioc-stream.json${bust}`, { cache: "no-store" });
    if (res.ok) {
      const data = (await res.json()) as IocStreamPayload;
      if (Array.isArray(data?.iocs) && data.iocs.length > 0) return data;
    }
  } catch {
    // fallback
  }
  return FALLBACK_IOC_STREAM;
}

interface GateEvidence {
  status: "PASS" | "FAIL";
  passed_count: number;
  failed_count: number;
  verified_at: string;
}

let gateEvidence: GateEvidence | null = null;

async function hydrateGateEvidence(): Promise<GateEvidence | null> {
  const bust = `?v=${Math.floor(Date.now() / 60000)}`;
  try {
    const res = await fetch(`./gate-evidence.json${bust}`, { cache: "no-store" });
    if (res.ok) return (await res.json()) as GateEvidence;
  } catch {
    // optional
  }
  return null;
}

interface KustoEvidence {
  status: "PASS" | "FAIL";
  curated_behavioral_tests: { total: number; passed: number; failed: number };
  imported_compiler_sweep: { tested: number; compiled_pass: number; compile_rate_pct: number };
}

let kustoEvidence: KustoEvidence | null = null;

async function hydrateKustoEvidence(): Promise<KustoEvidence | null> {
  const bust = `?v=${Math.floor(Date.now() / 60000)}`;
  try {
    const res = await fetch(`./kusto-evidence.json${bust}`, { cache: "no-store" });
    if (res.ok) return (await res.json()) as KustoEvidence;
  } catch {
    // optional
  }
  return null;
}

interface OpsOverviewPayload {
  schema: string;
  generated_at: string;
  separation_contract: string;
  numbers_verified: boolean;
  fallback_used: boolean;
  headline_verdict: string;
  generated_by: string;
  sections: {
    confirmed_or_priority: string;
    human_review_queue: string;
    baseline_and_noise_reduction: string;
    patrol_and_gaps: string;
  };
  frozen_counts: Record<string, number>;
  gate_status: string;
  kusto_status: string;
  coverage_gaps: string[];
}

interface AgentOpsTaskSummary {
  id: string;
  status: string;
  title: string;
  category: string;
  topic_owner: string;
  workers_used: string[];
  run_count: number;
  router_llm_calls: number;
  passthrough_hits: number;
  verdict: string;
  human_review_required: boolean;
  updated_at: string;
}

interface DualLoopSummary {
  run_id: string;
  target: string;
  mode: string;
  safety_policy: string;
  forced_passes_requested: number;
  total_passes_executed: number;
  captain_reruns_triggered: number;
  models_used: string[];
  prior_conclusions_leaked: boolean;
  discovered_totals: Record<string, number>;
  passes: Array<{
    pass: number | string;
    layer: string;
    model: string;
    role: string;
    prior_conclusions_passed: boolean;
    depth_score: number;
    discarded_conclusion: boolean;
    carried_forward_counts: Record<string, number>;
  }>;
}

interface AgentOpsStatePayload {
  schema: string;
  generated_at: string;
  architecture: {
    pillars: string[];
    router_pattern: string;
    safety_guardrail: string;
  };
  metrics: Record<string, number>;
  tasks: AgentOpsTaskSummary[];
  recent_loops: DualLoopSummary[];
}

interface RuleHardeningPayload {
  schema: string;
  generated_at: string;
  total_kql_rules_scanned: number;
  total_proposals: number;
  total_rules_impacted: number;
  proposals: Array<{
    id: string;
    pattern: string;
    surface: string;
    benign_context: string;
    exclusion_kql: string;
    matched_rule_count: number;
    proposed_kql_diff: string;
    review_status: string;
  }>;
}

let opsOverview: OpsOverviewPayload | null = null;
let agentOpsState: AgentOpsStatePayload | null = null;
let ruleHardening: RuleHardeningPayload | null = null;

async function hydrateOptionalJson<T>(filename: string): Promise<T | null> {
  const bust = `?v=${Math.floor(Date.now() / 60000)}`;
  try {
    const res = await fetch(`./${filename}${bust}`, { cache: "no-store" });
    if (res.ok) return (await res.json()) as T;
  } catch {
    // optional artifact
  }
  return null;
}

function buildBulkSentinelKql(iocs: IocEntry[]): string {
  const ips = Array.from(new Set(iocs.filter((i) => i.type === "ipv4" || i.type === "ipv6").map((i) => i.value)));
  const domains = Array.from(new Set(iocs.filter((i) => i.type === "domain").map((i) => i.value)));
  return `// Microsoft Sentinel — Bulk Threat-Actor & Offensive-AI IOC Hunt (${ips.length} IPs, ${domains.length} Domains)
let BadIPs = dynamic(${JSON.stringify(ips.slice(0, 200))});
let BadDomains = dynamic(${JSON.stringify(domains.slice(0, 100))});
union isfuzzy=true
(DeviceNetworkEvents | where TimeGenerated > ago(7d) | where RemoteIP in (BadIPs) or RemoteUrl has_any (BadDomains) | project TimeGenerated, Table="DeviceNetworkEvents", Entity=DeviceName, Indicator=coalesce(RemoteIP, RemoteUrl), Detail=InitiatingProcessCommandLine),
(SigninLogs | where TimeGenerated > ago(7d) | where IPAddress in (BadIPs) | project TimeGenerated, Table="SigninLogs", Entity=UserPrincipalName, Indicator=IPAddress, Detail=AppDisplayName),
(CommonSecurityLog | where TimeGenerated > ago(7d) | where DestinationIP in (BadIPs) or SourceIP in (BadIPs) | project TimeGenerated, Table="CommonSecurityLog", Entity=DeviceVendor, Indicator=coalesce(DestinationIP, SourceIP), Detail=RequestURL)
| sort by TimeGenerated desc`;
}

function buildWatchlistCsv(iocs: IocEntry[]): string {
  const header = "Indicator,Type,ThreatFamily,AttackSurface,MITRE,Confidence,FirstSeen,Source";
  const rows = iocs.map((i) =>
    [
      `"${i.value.replace(/"/g, '""')}"`,
      i.type,
      `"${i.threat_family.replace(/"/g, '""')}"`,
      `"${i.attack_surface}"`,
      `"${i.mitre_techniques.join(";")}"`,
      i.confidence,
      i.first_seen,
      `"${i.source.replace(/"/g, '""')}"`,
    ].join(",")
  );
  return [header, ...rows].join("\n");
}

function groupThreatActors() {
  const map = new Map<
    string,
    {
      name: string;
      ips: Set<string>;
      domains: Set<string>;
      cves: Set<string>;
      surfaces: Set<string>;
      mitre: Set<string>;
      shodanQueries: string[];
      kqlCount: number;
    }
  >();

  const ensure = (name: string) => {
    const key = (name || "Unknown").trim();
    if (!map.has(key)) {
      map.set(key, {
        name: key,
        ips: new Set(),
        domains: new Set(),
        cves: new Set(),
        surfaces: new Set(),
        mitre: new Set(),
        shodanQueries: [],
        kqlCount: 0,
      });
    }
    return map.get(key)!;
  };

  for (const ioc of ctx.iocStream.iocs) {
    const a = ensure(ioc.threat_family);
    if (ioc.type === "ipv4" || ioc.type === "ipv6") a.ips.add(ioc.value);
    else if (ioc.type === "domain" || ioc.type === "url") a.domains.add(ioc.value);
    else if (ioc.type === "cve") a.cves.add(ioc.value);
    a.surfaces.add(ioc.attack_surface);
    ioc.mitre_techniques.forEach((m) => a.mitre.add(m));
  }

  for (const sh of ctx.iocStream.shodan_hunts) {
    const a = ensure(sh.family);
    a.shodanQueries.push(`[${sh.platform}] ${sh.query}`);
    a.surfaces.add(sh.attack_surface);
    sh.mitre_techniques.forEach((m) => a.mitre.add(m));
  }

  for (const r of ctx.kqlRules) {
    if (r.family && r.family !== "unknown" && r.family !== "general") {
      for (const [k, v] of map.entries()) {
        if (k.toLowerCase().includes(r.family.toLowerCase()) || r.family.toLowerCase().includes(k.toLowerCase())) {
          v.kqlCount++;
        }
      }
    }
  }

  return Array.from(map.values()).sort(
    (a, b) => b.ips.size + b.domains.size + b.shodanQueries.length - (a.ips.size + a.domains.size + a.shodanQueries.length)
  );
}

let orbitalAnimId = 0;

function startOrbitalCanvas() {
  if (orbitalAnimId) cancelAnimationFrame(orbitalAnimId);
  const canvas = document.getElementById("orbitalCanvas") as HTMLCanvasElement | null;
  if (!canvas) return;
  const c = canvas.getContext("2d");
  if (!c) return;

  const dpr = Math.min(window.devicePixelRatio || 1, 2);
  const resize = () => {
    const rect = canvas.getBoundingClientRect();
    canvas.width = Math.max(300, Math.floor(rect.width * dpr));
    canvas.height = Math.max(300, Math.floor(rect.height * dpr));
  };
  resize();

  const stars = Array.from({ length: 55 }, () => ({
    x: Math.random(),
    y: Math.random(),
    r: Math.random() * 1.3 + 0.3,
    a: Math.random() * 0.6 + 0.2,
  }));

  // 3D wireframe sphere vertices (latitude/longitude rings)
  const drawWireOrb = (cx: number, cy: number, radius: number, t: number, color: string, coreColor: string, tilt: number) => {
    // Outer soft bloom
    const grad = c.createRadialGradient(cx, cy, radius * 0.1, cx, cy, radius * 2.4);
    grad.addColorStop(0, coreColor);
    grad.addColorStop(0.45, color + "55");
    grad.addColorStop(1, color + "00");
    c.fillStyle = grad;
    c.beginPath();
    c.arc(cx, cy, radius * 2.4, 0, Math.PI * 2);
    c.fill();

    // Tilted orbital rings
    c.save();
    c.translate(cx, cy);
    c.rotate(tilt);
    c.strokeStyle = color + "45";
    c.lineWidth = 1 * dpr;
    c.beginPath();
    c.ellipse(0, 0, radius * 2.1, radius * 0.72, 0, 0, Math.PI * 2);
    c.stroke();
    c.strokeStyle = "#f59e0b35";
    c.beginPath();
    c.ellipse(0, 0, radius * 2.55, radius * 0.95, 0.25, 0, Math.PI * 2);
    c.stroke();
    c.restore();

    // Rotating 3D geodesic wireframe lines
    c.save();
    c.strokeStyle = coreColor;
    c.lineWidth = 0.85 * dpr;
    for (let i = 0; i < 6; i++) {
      const ang = t * 0.55 + (i * Math.PI) / 6;
      c.beginPath();
      c.ellipse(cx, cy, Math.abs(Math.cos(ang)) * radius, radius, 0, 0, Math.PI * 2);
      c.stroke();
    }
    for (let j = -2; j <= 2; j++) {
      const yOff = (j / 3) * radius;
      const rLat = Math.sqrt(Math.max(0, radius * radius - yOff * yOff));
      c.beginPath();
      c.ellipse(cx, cy + yOff, rLat, rLat * 0.25, 0, 0, Math.PI * 2);
      c.stroke();
    }
    c.restore();
  };

  let t = 0;
  const frame = () => {
    if (!document.getElementById("orbitalCanvas")) return;
    t += 0.016;
    const w = canvas.width;
    const h = canvas.height;
    c.clearRect(0, 0, w, h);

    // Perspective horizon grid
    c.strokeStyle = "rgba(148, 163, 184, 0.08)";
    c.lineWidth = 1 * dpr;
    const horizon = h * 0.72;
    for (let i = 0; i < 7; i++) {
      const y = horizon + Math.pow(i / 6, 1.5) * (h - horizon);
      c.beginPath();
      c.moveTo(0, y);
      c.lineTo(w, y);
      c.stroke();
    }
    for (let i = -4; i <= 4; i++) {
      c.beginPath();
      c.moveTo(w * 0.5 + i * w * 0.06, horizon);
      c.lineTo(w * 0.5 + i * w * 0.26, h);
      c.stroke();
    }

    // Starfield
    for (const s of stars) {
      c.fillStyle = `rgba(226, 232, 240, ${s.a * (0.65 + 0.35 * Math.sin(t * 2 + s.x * 10))})`;
      c.beginPath();
      c.arc(s.x * w, s.y * h * 0.75, s.r * dpr, 0, Math.PI * 2);
      c.fill();
    }

    const pts = [
      { x: w * 0.28, y: h * 0.17, color: "#38bdf8", core: "#e0f2fe", tilt: -0.25 },
      { x: w * 0.73, y: h * 0.36, color: "#38bdf8", core: "#e0f2fe", tilt: 0.24 },
      { x: w * 0.29, y: h * 0.63, color: "#f59e0b", core: "#fef3c7", tilt: -0.14 },
      { x: w * 0.72, y: h * 0.75, color: "#38bdf8", core: "#e0f2fe", tilt: 0.18 },
    ];

    // Golden floor halo under node 03 DETECT
    const haloGrad = c.createRadialGradient(pts[2].x, pts[2].y + 42 * dpr, 8 * dpr, pts[2].x, pts[2].y + 42 * dpr, 125 * dpr);
    haloGrad.addColorStop(0, "rgba(245, 158, 11, 0.22)");
    haloGrad.addColorStop(0.65, "rgba(245, 158, 11, 0.45)");
    haloGrad.addColorStop(0.8, "rgba(251, 191, 36, 0.1)");
    haloGrad.addColorStop(1, "rgba(245, 158, 11, 0)");
    c.save();
    c.scale(1, 0.38);
    c.fillStyle = haloGrad;
    c.beginPath();
    c.arc(pts[2].x, (pts[2].y + 42 * dpr) / 0.38, 125 * dpr, 0, Math.PI * 2);
    c.fill();
    c.restore();

    // Glowing Bezier trajectories + comet streaks
    const segs: [number, number, string][] = [
      [0, 1, "#38bdf8"],
      [1, 2, "#fbbf24"],
      [2, 3, "#38bdf8"],
    ];
    segs.forEach(([i, j, col], idx) => {
      const a = pts[i];
      const b = pts[j];
      const cx1 = (a.x + b.x) * 0.5;
      const cy1 = a.y + (b.y - a.y) * 0.15;
      c.save();
      c.strokeStyle = col + "66";
      c.lineWidth = 1.6 * dpr;
      c.setLineDash([5 * dpr, 7 * dpr]);
      c.lineDashOffset = -t * 32;
      c.beginPath();
      c.moveTo(a.x, a.y);
      c.quadraticCurveTo(cx1, cy1, b.x, b.y);
      c.stroke();
      c.restore();

      // Moving comet head along quadratic Bezier
      const u = (t * 0.38 + idx * 0.33) % 1;
      const px = (1 - u) * (1 - u) * a.x + 2 * (1 - u) * u * cx1 + u * u * b.x;
      const py = (1 - u) * (1 - u) * a.y + 2 * (1 - u) * u * cy1 + u * u * b.y;
      const cg = c.createRadialGradient(px, py, 1, px, py, 12 * dpr);
      cg.addColorStop(0, "#ffffff");
      cg.addColorStop(0.4, col);
      cg.addColorStop(1, col + "00");
      c.fillStyle = cg;
      c.beginPath();
      c.arc(px, py, 12 * dpr, 0, Math.PI * 2);
      c.fill();
    });

    // Draw all 4 3D wireframe orbs
    const baseR = Math.min(w, h) * 0.056;
    pts.forEach((p, idx) => drawWireOrb(p.x, p.y, idx === 2 ? baseR * 1.15 : baseR, t + idx, p.color, p.core, p.tilt));

    orbitalAnimId = requestAnimationFrame(frame);
  };
  frame();
}

function renderHomeView() {
  const root = document.getElementById("mainContent")!;
  const newKqlCount = ctx.kqlRules.filter((r) => r.is_new).length;
  const totalArticles = ctx.payload.meta.raw_articles_ingested || ctx.payload.incidents.length;
  const totalIocs = ctx.iocStream.iocs.length;
  const totalShodan = ctx.iocStream.shodan_hunts.length;
  const actors = groupThreatActors();
  const syncDate = new Date(ctx.payload.meta.generated_at || Date.now());
  const diffMins = Math.max(0, Math.round((Date.now() - syncDate.getTime()) / 60000));
  const relAge = diffMins < 60 ? `${diffMins}m ago` : `${Math.floor(diffMins / 60)}h ${diffMins % 60}m ago`;
  const localSyncStr = `${syncDate.getFullYear()}-${String(syncDate.getMonth() + 1).padStart(2, "0")}-${String(syncDate.getDate()).padStart(2, "0")} ${String(syncDate.getHours()).padStart(2, "0")}:${String(syncDate.getMinutes()).padStart(2, "0")} (${relAge})`;

  root.innerHTML = `
    <section class="hero-wrap">
      <div>
        <div class="eyebrow">APAC SOC COMMAND • SENTINEL-ONLY STREAM • SYNCED ${esc(localSyncStr)}</div>
        <h1 class="hero-title">Defend at <em>machine</em> speed.</h1>
        <p class="hero-sub">
          Automated 30-minute ingestion of <strong>${ctx.kqlRules.length.toLocaleString()} Microsoft Sentinel KQL detections</strong>,
          <strong>${totalIocs.toLocaleString()} live IOCs</strong>, <strong>${totalShodan} Shodan infra hunts</strong>, and
          <strong>${actors.length} threat-actor / offensive-AI profiles</strong> — normalized for Sentinel, MITRE-mapped, and paired with Purple-Team playbooks.
        </p>
        <div class="hero-ctas">
          <button class="cta-light" id="heroBrowseKql">
            Browse ${ctx.kqlRules.length.toLocaleString()} KQL Rules <span class="kbd-hint">/</span>
          </button>
          <button class="cta-dark" id="heroCopyBlocklist">Copy Full IOC Blocklist (${totalIocs})</button>
          <button class="cta-dark" id="heroOpenActors">Threat Actors &amp; Infra (${actors.length})</button>
        </div>
        <div class="live-ticker">
          <span><span class="tag tag-new">AUTO-SYNC 1H</span></span>
          <a href="https://github.com/joyce0225/apac-cyber-intel/actions/workflows/deploy-pages.yml" target="_blank" rel="noopener" style="text-decoration:none;"><span class="tag tag-family">Sync Now ↗</span></a>
          ${gateEvidence ? `<a href="./gate-evidence.json" target="_blank" style="text-decoration:none;"><span class="tag tag-new">GATE: ${esc(gateEvidence.status)} (${gateEvidence.passed_count}/${gateEvidence.passed_count + gateEvidence.failed_count})</span></a>` : ""}
          ${kustoEvidence ? `<a href="./kusto-evidence.json" target="_blank" style="text-decoration:none;"><span class="tag tag-surface">KUSTO ENGINE: ${esc(kustoEvidence.status)} (${kustoEvidence.curated_behavioral_tests.passed}/${kustoEvidence.curated_behavioral_tests.total} TP • ${kustoEvidence.imported_compiler_sweep.compile_rate_pct}% compile)</span></a>` : ""}
          <span><strong>${newKqlCount}</strong> NEW KQL (7d)</span>
          <span><strong>${ctx.payload.incidents.length}</strong> APAC Incidents</span>
          <span><strong>${ctx.iocStream.attack_patterns.length}</strong> MITRE Patterns</span>
        </div>
      </div>

      <div class="orbital-stage">
        <canvas class="orbital-canvas" id="orbitalCanvas"></canvas>
        <div class="orb-label" id="nodeIngest" style="left:28%;top:26%;">
          <div class="orb-step">01 • INGEST</div>
          <div class="orb-pill">feeds <strong>${totalArticles.toLocaleString()}</strong></div>
        </div>
        <div class="orb-label" id="nodeExtract" style="left:73%;top:45%;">
          <div class="orb-step">02 • EXTRACT</div>
          <div class="orb-pill gold">iocs <strong>${totalIocs.toLocaleString()}</strong> · shodan <strong>${totalShodan}</strong></div>
        </div>
        <div class="orb-label" id="nodeDetect" style="left:29%;top:72%;">
          <div class="orb-step" style="color:#fde68a;">03 • DETECT</div>
          <div class="orb-pill gold">kql <strong>${ctx.kqlRules.length.toLocaleString()}</strong>${newKqlCount ? ` (+${newKqlCount} new)` : ""}</div>
        </div>
        <div class="orb-label" id="nodeRespond" style="left:72%;top:83%;">
          <div class="orb-step">04 • ACTORS</div>
          <div class="orb-pill">infra <strong>${actors.length}</strong></div>
        </div>
      </div>
    </section>

    <div class="container">
      <section class="panel">
        <h2>Senior SOC Quick-Copy Actions (Microsoft Sentinel Ready)</h2>
        <div class="bulk-actions">
          <button class="btn-sm btn-accent" id="homeCopyBulkKql">Copy All-IOC Sentinel Hunting KQL</button>
          <button class="btn-sm" id="homeCopyIps">Copy All IPv4/IPv6 Blocklist</button>
          <button class="btn-sm" id="homeCopyDomains">Copy All Malicious Domains</button>
          <button class="btn-sm" id="homeDlCsv">Download Sentinel Watchlist CSV</button>
          <button class="btn-sm" id="homeCopyActorsTxt">Copy Full Threat Actors &amp; Infra Summary</button>
          <a class="btn-sm" href="./kql-stream.json" target="_blank" style="text-decoration:none;">kql-stream.json</a>
          <a class="btn-sm" href="./ioc-stream.json" target="_blank" style="text-decoration:none;">ioc-stream.json</a>
          <a class="btn-sm" href="./ops-overview.json" target="_blank" style="text-decoration:none;">ops-overview.json</a>
        </div>
      </section>
      <section class="panel" style="margin-top:14px;">
        <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;">
          <div>
            <div style="font-size:0.72rem;letter-spacing:0.12em;text-transform:uppercase;color:var(--gold-soft);margin-bottom:4px;">AI-NATIVE OPS OVERVIEW • SCRIPTS DO MATH, AGENT DOES PROSE</div>
            <div style="font-size:1rem;font-weight:600;color:#f8fafc;">${esc(opsOverview?.headline_verdict || `${ctx.payload.incidents.length} APAC incidents tracked across ${ctx.kqlRules.length} Sentinel rules.`)}</div>
            <div style="font-size:0.82rem;color:var(--muted);margin-top:4px;">${esc(opsOverview?.sections?.baseline_and_noise_reduction || "No-RAG compounding memory (data/triage-experience.md) + Router pass-through + dual-layer loops ready.")}</div>
          </div>
          <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
            ${opsOverview?.numbers_verified ? `<span class="tag tag-new">NUMBERS VERIFIED</span>` : ""}
            ${agentOpsState ? `<span class="tag tag-surface">ROUTER SAVED: ${agentOpsState.metrics.router_calls_saved_passthrough || 0}</span>` : ""}
            <button class="btn-sm btn-accent" id="homeOpenAiOps">Open AI SecOps &amp; Loops →</button>
          </div>
        </div>
      </section>
    </div>
  `;

  startOrbitalCanvas();

  document.getElementById("homeOpenAiOps")?.addEventListener("click", () => { ctx.activeTab = "aiops"; renderShell(); });

  document.getElementById("heroBrowseKql")?.addEventListener("click", () => { ctx.activeTab = "kql"; renderShell(); });
  document.getElementById("heroOpenActors")?.addEventListener("click", () => { ctx.activeTab = "actors"; renderShell(); });
  document.getElementById("heroCopyBlocklist")?.addEventListener("click", (e) => {
    const list = ctx.iocStream.iocs.map((i) => i.value).join("\n");
    copyText(list, e.target as HTMLElement, `Copied ${ctx.iocStream.iocs.length} IOCs!`);
  });

  document.getElementById("nodeIngest")?.addEventListener("click", () => { ctx.activeTab = "map"; renderShell(); });
  document.getElementById("nodeExtract")?.addEventListener("click", () => { ctx.activeTab = "ioc"; renderShell(); });
  document.getElementById("nodeDetect")?.addEventListener("click", () => { ctx.activeTab = "kql"; renderShell(); });
  document.getElementById("nodeRespond")?.addEventListener("click", () => { ctx.activeTab = "actors"; renderShell(); });

  document.getElementById("homeCopyBulkKql")?.addEventListener("click", (e) =>
    copyText(buildBulkSentinelKql(ctx.iocStream.iocs), e.target as HTMLElement, "Copied Bulk KQL!")
  );
  document.getElementById("homeCopyIps")?.addEventListener("click", (e) => {
    const ips = Array.from(new Set(ctx.iocStream.iocs.filter((i) => i.type === "ipv4" || i.type === "ipv6").map((i) => i.value))).join("\n");
    copyText(ips, e.target as HTMLElement, "Copied All IPs!");
  });
  document.getElementById("homeCopyDomains")?.addEventListener("click", (e) => {
    const doms = Array.from(new Set(ctx.iocStream.iocs.filter((i) => i.type === "domain").map((i) => i.value))).join("\n");
    copyText(doms, e.target as HTMLElement, "Copied All Domains!");
  });
  document.getElementById("homeDlCsv")?.addEventListener("click", () =>
    downloadFile("apac-sentinel-watchlist-iocs.csv", buildWatchlistCsv(ctx.iocStream.iocs), "text/csv;charset=utf-8")
  );
  document.getElementById("homeCopyActorsTxt")?.addEventListener("click", (e) => {
    const md = actors
      .map(
        (a) =>
          `## ${a.name}\n- Attack Surfaces: ${Array.from(a.surfaces).join(", ")}\n- MITRE: ${Array.from(a.mitre).join(", ")}\n- IPs (${a.ips.size}): ${Array.from(a.ips).join(", ") || "None"}\n- Domains (${a.domains.size}): ${Array.from(a.domains).join(", ") || "None"}\n- Shodan/Infra Hunts: ${a.shodanQueries.join(" | ") || "None"}`
      )
      .join("\n\n");
    copyText(md, e.target as HTMLElement, `Copied ${actors.length} Actors!`);
  });
}

function renderActorsView() {
  const root = document.getElementById("mainContent")!;
  const actors = groupThreatActors();
  const q = ctx.actorSearch.trim().toLowerCase();
  const filtered = q
    ? actors.filter((a) =>
        `${a.name} ${Array.from(a.ips).join(" ")} ${Array.from(a.domains).join(" ")} ${Array.from(a.mitre).join(" ")} ${Array.from(a.surfaces).join(" ")}`
          .toLowerCase()
          .includes(q)
      )
    : actors;

  const fullExportMd = filtered
    .map(
      (a) =>
        `### ${a.name}\nAttack Surfaces: ${Array.from(a.surfaces).join(", ")}\nMITRE: ${Array.from(a.mitre).join(", ")}\nIPs (${a.ips.size}): ${Array.from(a.ips).join(", ") || "-"}\nDomains (${a.domains.size}): ${Array.from(a.domains).join(", ") || "-"}\nShodan/Infra: ${a.shodanQueries.join(" | ") || "-"}`
    )
    .join("\n\n");

  root.innerHTML = `
    <div class="container">
      <div class="stream-banner">
        <div><strong>Threat Actors &amp; Offensive-AI Infrastructure Directory (${filtered.length} groups)</strong> — Grouped IPs, domains, MITRE TTPs &amp; Shodan fingerprints</div>
        <div style="display:flex;gap:8px;flex-wrap:wrap;">
          <button class="btn-sm btn-accent" id="copyAllActorsBtn">Copy Full Threat Actors &amp; Infra List</button>
          <button class="btn-sm" id="dlActorsJson">Download Actors JSON</button>
        </div>
      </div>

      <div class="filter-bar">
        <input class="search-box" id="actorSearchInput" value="${esc(ctx.actorSearch)}" placeholder="Search threat actor / tool family (artex, ares, cyberstrikeai, cairn, ollama, ivanti...), IP, domain, or MITRE ID..." />
      </div>

      <div class="actor-grid">
        ${filtered
          .map((a) => {
            const ips = Array.from(a.ips);
            const doms = Array.from(a.domains);
            const block = `Actor/Family: ${a.name}\nSurfaces: ${Array.from(a.surfaces).join(", ")}\nMITRE: ${Array.from(a.mitre).join(", ")}\nIPs:\n${ips.join("\n") || "(none)"}\nDomains:\n${doms.join("\n") || "(none)"}\nShodan/Infra:\n${a.shodanQueries.join("\n") || "(none)"}`;
            return `
            <div class="inc-card">
              <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;">
                <div class="inc-title">${esc(a.name)}</div>
                <button class="btn-sm copy-one-actor" data-actor="${esc(a.name)}">Copy Infra</button>
              </div>
              <div class="inc-tags">
                <button class="tag actor-jump-ioc" style="cursor:pointer;" data-actor="${esc(a.name)}" title="Open Full IOC List filtered to ${esc(a.name)}">${ips.length} IPs • ${doms.length} Domains ↗</button>
                <button class="tag actor-jump-shodan" style="cursor:pointer;" data-actor="${esc(a.name)}" title="Open Shodan Hunts filtered to ${esc(a.name)}">${a.shodanQueries.length} Shodan ↗</button>
                ${a.kqlCount > 0 ? `<button class="tag tag-new actor-jump-kql" style="cursor:pointer;" data-actor="${esc(a.name)}" title="View all ${a.kqlCount} Sentinel KQL rules for ${esc(a.name)}">${a.kqlCount} KQL Rules ↗</button>` : ""}
              </div>
              <div class="inc-tags">
                ${Array.from(a.surfaces).map((s) => `<span class="tag tag-surface">${esc(s)}</span>`).join("")}
                ${Array.from(a.mitre).slice(0, 5).map((m) => `<span class="tag tag-mitre">${esc(m)}</span>`).join("")}
              </div>
              <pre class="kql-code" style="max-height:170px;">${esc(block)}</pre>
            </div>`;
          })
          .join("")}
      </div>
    </div>
  `;

  document.getElementById("actorSearchInput")?.addEventListener("change", (e) => {
    ctx.actorSearch = (e.target as HTMLInputElement).value;
    renderActorsView();
  });
  document.getElementById("copyAllActorsBtn")?.addEventListener("click", (e) =>
    copyText(fullExportMd, e.target as HTMLElement, `Copied ${filtered.length} Actors!`)
  );
  document.getElementById("dlActorsJson")?.addEventListener("click", () => {
    const serializable = filtered.map((a) => ({
      name: a.name,
      attack_surfaces: Array.from(a.surfaces),
      mitre_techniques: Array.from(a.mitre),
      ips: Array.from(a.ips),
      domains: Array.from(a.domains),
      cves: Array.from(a.cves),
      shodan_queries: a.shodanQueries,
      kql_rule_count: a.kqlCount,
    }));
    downloadFile("apac-threat-actors-infra.json", JSON.stringify(serializable, null, 2), "application/json");
  });
  document.querySelectorAll(".copy-one-actor").forEach((btn) => {
    btn.addEventListener("click", () => {
      const a = filtered.find((x) => x.name === btn.getAttribute("data-actor"));
      if (a) {
        const txt = `# ${a.name}\nIPs:\n${Array.from(a.ips).join("\n")}\nDomains:\n${Array.from(a.domains).join("\n")}\nShodan:\n${a.shodanQueries.join("\n")}`;
        copyText(txt, btn as HTMLElement, "Copied!");
      }
    });
  });
  document.querySelectorAll(".actor-jump-kql").forEach((btn) => {
    btn.addEventListener("click", () => {
      const actor = (btn.getAttribute("data-actor") || "").toLowerCase();
      const matchedFamily = ctx.kqlRules.find(
        (r) => r.family && (actor.includes(r.family.toLowerCase()) || r.family.toLowerCase().includes(actor))
      )?.family;
      ctx.activeTab = "kql";
      ctx.kqlViewMode = "rules";
      ctx.kqlNewOnly = false;
      ctx.activeKqlPlatform = "ALL";
      ctx.activeKqlSurface = "ALL";
      ctx.activeKqlTable = "ALL";
      ctx.activeKqlFamily = matchedFamily || "ALL";
      ctx.kqlSearch = matchedFamily ? "" : actor;
      ctx.kqlPage = 1;
      renderShell();
    });
  });
  document.querySelectorAll(".actor-jump-shodan").forEach((btn) => {
    btn.addEventListener("click", () => {
      ctx.activeTab = "ioc";
      ctx.iocSubTab = "shodan";
      ctx.activeIocSurface = "ALL";
      ctx.iocSearch = btn.getAttribute("data-actor") || "";
      renderShell();
    });
  });
  document.querySelectorAll(".actor-jump-ioc").forEach((btn) => {
    btn.addEventListener("click", () => {
      ctx.activeTab = "ioc";
      ctx.iocSubTab = "full";
      ctx.activeIocType = "ALL";
      ctx.activeIocSurface = "ALL";
      ctx.iocSearch = btn.getAttribute("data-actor") || "";
      renderShell();
    });
  });
}

function renderIocView() {
  const root = document.getElementById("mainContent")!;
  const stream = ctx.iocStream;
  const iocStreamUrl = new URL("./ioc-stream.json", window.location.href).href;
  const q = ctx.iocSearch.trim().toLowerCase();

  const allSurfaces = [
    "ALL",
    ...Array.from(new Set([...stream.iocs.map((i) => i.attack_surface), ...stream.shodan_hunts.map((s) => s.attack_surface)])).sort(),
  ];
  const allIocTypes = ["ALL", ...Array.from(new Set(stream.iocs.map((i) => i.type))).sort()];

  const filteredIocs = stream.iocs.filter((i) => {
    if (ctx.activeIocType !== "ALL" && i.type !== ctx.activeIocType) return false;
    if (ctx.activeIocSurface !== "ALL" && i.attack_surface !== ctx.activeIocSurface) return false;
    if (q) {
      const hay = `${i.value} ${i.type} ${i.threat_family} ${i.attack_surface} ${i.mitre_techniques.join(" ")} ${i.notes}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  let contentHtml = "";
  if (ctx.iocSubTab === "full") {
    contentHtml = `
      <div class="bulk-actions">
        <button class="btn-sm btn-accent" id="copyFilteredList">Copy Full Filtered List (${filteredIocs.length})</button>
        <button class="btn-sm" id="copyFilteredBulkKql">Copy Single Sentinel KQL for All ${filteredIocs.length} IOCs</button>
        <button class="btn-sm" id="dlFilteredCsv">Export Sentinel Watchlist CSV</button>
      </div>
      <div class="ioc-table-wrap">
        <table class="ioc-table">
          <thead>
            <tr>
              <th>Indicator</th>
              <th>Type</th>
              <th>Threat Family / Actor</th>
              <th>Attack Surface</th>
              <th>MITRE</th>
              <th>First Seen</th>
              <th>Pivot</th>
            </tr>
          </thead>
          <tbody>
            ${filteredIocs
              .map(
                (ioc) => `
              <tr>
                <td><strong>${esc(ioc.value)}</strong></td>
                <td>${esc(ioc.type.toUpperCase())}</td>
                <td>${esc(ioc.threat_family)}</td>
                <td>${esc(ioc.attack_surface)}</td>
                <td>${esc(ioc.mitre_techniques.join(", "))}</td>
                <td>${esc(ioc.first_seen)}</td>
                <td><button class="btn-sm copy-ioc-kql" data-id="${esc(ioc.id)}">KQL</button></td>
              </tr>`
              )
              .join("")}
          </tbody>
        </table>
      </div>`;
  } else if (ctx.iocSubTab === "shodan") {
    const filtered = stream.shodan_hunts.filter((s) => {
      if (ctx.activeIocSurface !== "ALL" && s.attack_surface !== ctx.activeIocSurface) return false;
      if (q) {
        const hay = `${s.name} ${s.platform} ${s.family} ${s.query} ${s.attack_surface} ${s.mitre_techniques.join(" ")}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
    contentHtml = filtered
      .map(
        (sh) => `
      <div class="inc-card">
        <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:10px;flex-wrap:wrap;">
          <div class="inc-title">${esc(sh.name)}</div>
          <div style="display:flex;gap:6px;">
            <button class="btn-sm copy-shodan-q" data-id="${esc(sh.id)}">Copy ${esc(sh.platform)} Query</button>
            <button class="btn-sm copy-shodan-kql" data-id="${esc(sh.id)}">Copy Sentinel KQL</button>
          </div>
        </div>
        <div class="inc-tags">
          <span class="tag">${esc(sh.platform)}</span>
          <span class="tag tag-family">${esc(sh.family)}</span>
          <span class="tag tag-surface">${esc(sh.attack_surface)}</span>
          <span class="tag tag-mitre">${esc(sh.mitre_techniques.join(", "))}</span>
        </div>
        <pre class="kql-code">// ${esc(sh.platform)}\n${esc(sh.query)}\n\n// Sentinel Companion Hunt\n${esc(sh.sentinel_kql)}</pre>
      </div>`
      )
      .join("");
  } else if (ctx.iocSubTab === "patterns") {
    contentHtml = stream.attack_patterns
      .map(
        (pat) => `
      <div class="inc-card">
        <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:10px;flex-wrap:wrap;">
          <div class="inc-title">${esc(pat.id)}: ${esc(pat.name)}</div>
          <button class="btn-sm copy-pat-kql" data-id="${esc(pat.id)}">Copy Sentinel KQL</button>
        </div>
        <div class="inc-tags">
          <span class="tag tag-surface">${esc(pat.attack_surface)}</span>
          <span class="tag tag-mitre">${esc(pat.mitre_techniques.join(", "))}</span>
          <span class="tag">${esc(pat.severity)}</span>
          <span class="tag">Tables: ${esc(pat.sentinel_tables.join(", "))}</span>
        </div>
        <div class="ttp-chain">${pat.ttp_chain.map((step) => `<span class="ttp-step">${esc(step)}</span>`).join(" → ")}</div>
        <div class="inc-summary">${esc(pat.description)}</div>
        <pre class="kql-code">${esc(pat.sentinel_kql)}</pre>
      </div>`
      )
      .join("");
  } else {
    contentHtml = stream.parse_skills
      .map(
        (sk) => `
      <div class="inc-card">
        <div class="inc-title">${esc(sk.name)}</div>
        <div class="inc-summary">${esc(sk.description)}</div>
        <a class="art-link" href="${esc(sk.reference)}" target="_blank" rel="noopener">${esc(sk.reference)}</a>
      </div>`
      )
      .join("");
  }

  root.innerHTML = `
    <div class="container">
      <div class="stream-banner">
        <div><strong>Full IOC &amp; Shodan Stream:</strong> <code>${esc(iocStreamUrl)}</code></div>
        <div style="display:flex;gap:8px;">
          <button class="btn-sm" id="copyIocStreamBtn">Copy Stream URL</button>
          <a class="btn-sm" href="./ioc-stream.json" target="_blank" style="text-decoration:none;">Raw JSON</a>
        </div>
      </div>

      <section class="panel">
        <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;margin-bottom:12px;">
          <h2 style="margin:0;">Full IOC Blocklist, Shodan Hunts &amp; Attack Patterns</h2>
          <div class="nav-tabs">
            <button class="pill ${ctx.iocSubTab === "full" ? "active" : ""}" id="subFull">Full IOC List (${stream.iocs.length})</button>
            <button class="pill ${ctx.iocSubTab === "shodan" ? "active" : ""}" id="subShodan">Shodan / Infra (${stream.shodan_hunts.length})</button>
            <button class="pill ${ctx.iocSubTab === "patterns" ? "active" : ""}" id="subPatterns">Attack Patterns (${stream.attack_patterns.length})</button>
            <button class="pill ${ctx.iocSubTab === "skills" ? "active" : ""}" id="subSkills">Forefy Parse-* (${stream.parse_skills.length})</button>
          </div>
        </div>
        ${
          ctx.iocSubTab !== "skills"
            ? `<div class="filter-bar">
                <input class="search-box" id="iocSearchInput" value="${esc(ctx.iocSearch)}" placeholder="Filter full IOC list by IP, domain, actor/family, CVE, or MITRE..." />
                <select class="filter-select" id="iocSurfaceSel">
                  ${allSurfaces.map((s) => `<option value="${esc(s)}" ${ctx.activeIocSurface === s ? "selected" : ""}>${s === "ALL" ? "All Attack Surfaces" : esc(s)}</option>`).join("")}
                </select>
                ${
                  ctx.iocSubTab === "full"
                    ? `<select class="filter-select" id="iocTypeSel">
                        ${allIocTypes.map((t) => `<option value="${esc(t)}" ${ctx.activeIocType === t ? "selected" : ""}>${t === "ALL" ? "All IOC Types" : esc(t.toUpperCase())}</option>`).join("")}
                      </select>`
                    : ""
                }
              </div>`
            : ""
        }
        ${contentHtml}
      </section>
    </div>
  `;

  document.getElementById("subFull")?.addEventListener("click", () => { ctx.iocSubTab = "full"; renderIocView(); });
  document.getElementById("subShodan")?.addEventListener("click", () => { ctx.iocSubTab = "shodan"; renderIocView(); });
  document.getElementById("subPatterns")?.addEventListener("click", () => { ctx.iocSubTab = "patterns"; renderIocView(); });
  document.getElementById("subSkills")?.addEventListener("click", () => { ctx.iocSubTab = "skills"; renderIocView(); });
  document.getElementById("copyIocStreamBtn")?.addEventListener("click", (e) => copyText(iocStreamUrl, e.target as HTMLElement));

  document.getElementById("iocSearchInput")?.addEventListener("change", (e) => { ctx.iocSearch = (e.target as HTMLInputElement).value; renderIocView(); });
  document.getElementById("iocSurfaceSel")?.addEventListener("change", (e) => { ctx.activeIocSurface = (e.target as HTMLSelectElement).value; renderIocView(); });
  document.getElementById("iocTypeSel")?.addEventListener("change", (e) => { ctx.activeIocType = (e.target as HTMLSelectElement).value; renderIocView(); });

  document.getElementById("copyFilteredList")?.addEventListener("click", (e) =>
    copyText(filteredIocs.map((i) => i.value).join("\n"), e.target as HTMLElement, `Copied ${filteredIocs.length} IOCs!`)
  );
  document.getElementById("copyFilteredBulkKql")?.addEventListener("click", (e) =>
    copyText(buildBulkSentinelKql(filteredIocs), e.target as HTMLElement, "Copied Bulk Sentinel KQL!")
  );
  document.getElementById("dlFilteredCsv")?.addEventListener("click", () =>
    downloadFile("apac-sentinel-watchlist-filtered.csv", buildWatchlistCsv(filteredIocs), "text/csv;charset=utf-8")
  );
  document.querySelectorAll(".copy-ioc-kql").forEach((btn) => {
    btn.addEventListener("click", () => {
      const item = stream.iocs.find((i) => i.id === btn.getAttribute("data-id"));
      if (item) copyText(item.sentinel_kql, btn as HTMLElement, "Copied!");
    });
  });
  document.querySelectorAll(".copy-shodan-q").forEach((btn) => {
    btn.addEventListener("click", () => {
      const item = stream.shodan_hunts.find((i) => i.id === btn.getAttribute("data-id"));
      if (item) copyText(item.query, btn as HTMLElement, "Copied!");
    });
  });
  document.querySelectorAll(".copy-shodan-kql").forEach((btn) => {
    btn.addEventListener("click", () => {
      const item = stream.shodan_hunts.find((i) => i.id === btn.getAttribute("data-id"));
      if (item) copyText(item.sentinel_kql, btn as HTMLElement, "Copied!");
    });
  });
  document.querySelectorAll(".copy-pat-kql").forEach((btn) => {
    btn.addEventListener("click", () => {
      const item = stream.attack_patterns.find((i) => i.id === btn.getAttribute("data-id"));
      if (item) copyText(item.sentinel_kql, btn as HTMLElement, "Copied!");
    });
  });
}

function toSentinelTactic(raw: string): string {
  const valid = new Set([
    "InitialAccess", "Execution", "Persistence", "PrivilegeEscalation", "DefenseEvasion",
    "CredentialAccess", "Discovery", "LateralMovement", "Collection", "CommandAndControl",
    "Exfiltration", "Impact", "Reconnaissance", "ResourceDevelopment",
  ]);
  const cleaned = (raw || "").split(" / ")[0].replace(/[^A-Za-z]/g, "");
  return valid.has(cleaned) ? cleaned : "Execution";
}

function toIsoDuration(val: string | undefined, fallback: string): string {
  if (!val) return fallback;
  const m = val.trim().match(/^(\d+)\s*([mhd])$/i);
  if (!m) return fallback;
  const n = m[1];
  const u = m[2].toLowerCase();
  if (u === "m") return `PT${n}M`;
  if (u === "h") return `PT${n}H`;
  return `P${n}D`;
}

function exportSentinelArm(rule: KqlDetection) {
  const tech = (rule.mitre_technique || "T1059").match(/T\d{4}(?:\.\d{3})?/)?.[0] || "T1059";
  const arm = {
    $schema: "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
    contentVersion: "1.0.0.0",
    parameters: { workspace: { type: "string" } },
    resources: [
      {
        id: `[concat(resourceId('Microsoft.OperationalInsights/workspaces/providers', parameters('workspace'), 'Microsoft.SecurityInsights'),'/alertRules/${rule.id.toLowerCase()}')]`,
        name: `[concat(parameters('workspace'),'/Microsoft.SecurityInsights/${rule.id.toLowerCase()}')]`,
        type: "Microsoft.OperationalInsights/workspaces/providers/alertRules",
        kind: "Scheduled",
        apiVersion: "2023-12-01-preview",
        properties: {
          displayName: `[APAC Intel] ${rule.title}`,
          description: rule.description,
          severity: rule.severity === "Critical" ? "High" : rule.severity,
          enabled: true,
          query: rule.kql,
          queryFrequency: toIsoDuration(rule.query_frequency, "PT1H"),
          queryPeriod: toIsoDuration(rule.query_period, "PT24H"),
          triggerOperator: "GreaterThan",
          triggerThreshold: 0,
          tactics: [toSentinelTactic(rule.mitre_tactic)],
          techniques: [tech],
          entityMappings: [
            { entityType: "Host", fieldMappings: [{ identifier: "HostName", columnName: "DeviceName" }] },
            { entityType: "Account", fieldMappings: [{ identifier: "Name", columnName: "AccountName" }] },
            { entityType: "IP", fieldMappings: [{ identifier: "Address", columnName: "IPAddress" }] },
          ],
        },
      },
    ],
  };
  downloadFile(`${rule.id.toLowerCase()}-sentinel-arm.json`, JSON.stringify(arm, null, 2), "application/json");
}

function renderKqlView() {
  const root = document.getElementById("mainContent")!;
  const streamUrl = new URL("./kql-stream.json", window.location.href).href;
  const newCount = ctx.kqlRules.filter((r) => r.is_new).length;

  const allPlatforms = ["ALL", ...Array.from(new Set(ctx.kqlRules.map((r) => r.platform || "Microsoft Sentinel"))).sort()];
  const allSurfaces = ["ALL", ...Array.from(new Set(ctx.kqlRules.map((r) => r.attack_surface || "Endpoint / Kernel"))).sort()];
  const allFamilies = ["ALL", ...Array.from(new Set(ctx.kqlRules.map((r) => r.family || "general"))).sort()];
  const allTables = ["ALL", ...Array.from(new Set(ctx.kqlRules.flatMap((r) => r.tables))).sort()];

  const q = ctx.kqlSearch.trim().toLowerCase();
  const filteredRules = ctx.kqlRules.filter((r) => {
    if (ctx.kqlNewOnly && !r.is_new) return false;
    if (ctx.activeKqlPlatform !== "ALL" && (r.platform || "Microsoft Sentinel") !== ctx.activeKqlPlatform) return false;
    if (ctx.activeKqlSurface !== "ALL" && (r.attack_surface || "Endpoint / Kernel") !== ctx.activeKqlSurface) return false;
    if (ctx.activeKqlFamily !== "ALL" && (r.family || "general") !== ctx.activeKqlFamily) return false;
    if (ctx.activeKqlTable !== "ALL" && !r.tables.includes(ctx.activeKqlTable)) return false;
    if (q) {
      const hay = `${r.id} ${r.title} ${r.family || ""} ${r.platform || ""} ${r.attack_surface || ""} ${r.mitre_technique} ${r.tables.join(" ")} ${r.kql}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  const totalPages = Math.max(1, Math.ceil(filteredRules.length / PAGE_SIZE));
  if (ctx.kqlPage > totalPages) ctx.kqlPage = 1;
  const pageRules = filteredRules.slice((ctx.kqlPage - 1) * PAGE_SIZE, ctx.kqlPage * PAGE_SIZE);

  const tableBundles: TableBundle[] =
    ctx.mergedByTable.length > 0
      ? ctx.mergedByTable
      : allTables
          .filter((t) => t !== "ALL")
          .map((table) => {
            const rules = ctx.kqlRules.filter((r) => r.tables.includes(table));
            return {
              table,
              rule_count: rules.length,
              rule_ids: rules.slice(0, 25).map((r) => r.id),
              mitre_techniques: Array.from(new Set(rules.map((r) => r.mitre_technique))).slice(0, 10),
              linked_cve_count: Array.from(new Set(rules.flatMap((r) => (r.linked_cves || []).map((c) => c.cve)))).length,
              kql: rules.slice(0, 25).map((r) => `// === [${r.id}] ${r.title} ===\n${r.kql}`).join("\n\n"),
            };
          });

  const bodyHtml =
    ctx.kqlViewMode === "tables"
      ? tableBundles
          .map(
            (tb) => `
          <div class="inc-card">
            <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:10px;flex-wrap:wrap;">
              <div class="inc-title">Sentinel Table: ${esc(tb.table)} (${tb.rule_count} rules)</div>
              <button class="btn-sm copy-table-btn" data-table="${esc(tb.table)}">Copy Merged Table KQL</button>
            </div>
            <div class="inc-tags">
              <span class="tag tag-mitre">MITRE: ${esc(tb.mitre_techniques.slice(0, 8).join(", "))}</span>
              <span class="tag">Linked CVEs: ${tb.linked_cve_count}</span>
            </div>
            <pre class="kql-code">${esc(tb.kql)}</pre>
          </div>`
          )
          .join("")
      : pageRules
          .map((rule) => {
            const matched = ctx.payload.incidents.filter((i) => i.attack_type === rule.attack_type);
            const research = rule.research_sources || [];
            const cves = rule.linked_cves || [];
            const cveHtml = cves.length
              ? `<div class="inc-tags">${cves
                  .map((c) => {
                    const epss = typeof c.epss_score === "number" ? ` • EPSS ${(c.epss_score * 100).toFixed(1)}%` : "";
                    const rw = c.ransomware_use ? " • KEV-Ransomware" : "";
                    return `<a class="tag" style="color:#fca5a5;border-color:rgba(239,68,68,0.4);text-decoration:none;" href="https://nvd.nist.gov/vuln/detail/${esc(c.cve)}" target="_blank" rel="noopener" title="${esc(c.vendor_product)}: ${esc(c.name)}">${esc(c.cve)}${epss}${rw}</a>`;
                  })
                  .join("")}</div>`
              : "";
            const linkedHtml = matched.length
              ? `<details class="linked-box"><summary>Linked APAC Incidents (${matched.length})</summary><div class="linked-list">${matched.map((inc) => `<div class="linked-item"><span class="tag">${esc(inc.country_region)}</span><span class="linked-date">${esc(inc.reported_date)}</span><a href="${esc(inc.articles?.[0]?.url || "#")}" target="_blank" rel="noopener">${esc(inc.victim)}</a></div>`).join("")}</div></details>`
              : "";
            const researchHtml = research.length
              ? `<details class="linked-box"><summary>Merged Vendor Research (${research.length})</summary><div class="linked-list">${research.map((rs) => `<div class="linked-item"><span class="tag">${esc(rs.vendor)}</span><a href="${esc(rs.url)}" target="_blank" rel="noopener">${esc(rs.title)}</a></div>`).join("")}</div></details>`
              : "";

            return `
            <div class="inc-card">
              <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:10px;flex-wrap:wrap;">
                <div class="inc-title">
                  ${rule.is_new ? `<span class="tag tag-new" title="First seen ${esc(rule.first_seen_at || "")}">NEW</span> ` : ""}${esc(rule.id)}: ${esc(rule.title)}
                </div>
                <div style="display:flex;gap:6px;flex-wrap:wrap;">
                  <button class="btn-sm copy-kql-btn" data-id="${esc(rule.id)}">Copy KQL</button>
                  <button class="btn-sm copy-shadow-btn" data-id="${esc(rule.id)}" title="Copy 7-day daily hit volume estimator for safe Shadow-Run in Sentinel">Shadow-Run KQL</button>
                  <button class="btn-sm arm-kql-btn" data-id="${esc(rule.id)}">Export ARM</button>
                </div>
              </div>
              <div class="inc-tags">
                ${rule.attack_surface ? `<span class="tag tag-surface">${esc(rule.attack_surface)}</span>` : ""}
                <span class="tag tag-mitre">MITRE: ${esc(rule.mitre_technique)}</span>
                ${rule.family ? `<span class="tag tag-family">${esc(rule.family)}</span>` : ""}
                ${rule.platform ? `<span class="tag">${esc(rule.platform)}</span>` : ""}
                <span class="tag">Tables: ${esc(rule.tables.join(", "))}</span>
              </div>
              <div class="inc-summary">${esc(rule.description)}</div>
              ${cveHtml}
              ${linkedHtml}
              ${researchHtml}
              <pre class="kql-code">${esc(rule.kql)}</pre>
            </div>`;
          })
          .join("");

  root.innerHTML = `
    <div class="container">
      <div class="stream-banner">
        <div><strong>Sentinel KQL-Only Stream (${ctx.kqlRules.length} rules • ${newCount} NEW in 7d):</strong> <code>${esc(streamUrl)}</code></div>
        <div style="display:flex;gap:8px;flex-wrap:wrap;">
          <button class="btn-sm" id="copyStreamBtn">Copy Stream URL</button>
          <a class="btn-sm" href="./kql-stream.json" target="_blank" style="text-decoration:none;">Raw JSON</a>
        </div>
      </div>

      <section class="panel">
        <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;margin-bottom:12px;">
          <h2 style="margin:0;">Sentinel KQL Detections (${filteredRules.length} matching)</h2>
          <div class="nav-tabs">
            <button class="pill ${ctx.kqlNewOnly ? "active" : ""}" id="toggleNewOnly">NEW Only (${newCount})</button>
            <button class="pill ${ctx.kqlViewMode === "rules" ? "active" : ""}" id="modeRules">Rules (${filteredRules.length})</button>
            <button class="pill ${ctx.kqlViewMode === "tables" ? "active" : ""}" id="modeTables">Merged by Table (${tableBundles.length})</button>
          </div>
        </div>
        ${
          ctx.kqlViewMode === "rules"
            ? `<div class="filter-bar">
                <input class="search-box" id="kqlSearchInput" value="${esc(ctx.kqlSearch)}" placeholder="Search 1,066+ KQL rules by title, family, MITRE, CVE, or KQL..." />
                <select class="filter-select" id="kqlPlatformSel">${allPlatforms.map((p) => `<option value="${esc(p)}" ${ctx.activeKqlPlatform === p ? "selected" : ""}>${p === "ALL" ? "All Platforms" : esc(p)}</option>`).join("")}</select>
                <select class="filter-select" id="kqlSurfaceSel">${allSurfaces.map((s) => `<option value="${esc(s)}" ${ctx.activeKqlSurface === s ? "selected" : ""}>${s === "ALL" ? "All Attack Surfaces" : esc(s)}</option>`).join("")}</select>
                <select class="filter-select" id="kqlFamilySel">${allFamilies.map((f) => `<option value="${esc(f)}" ${ctx.activeKqlFamily === f ? "selected" : ""}>${f === "ALL" ? `All Families (${allFamilies.length - 1})` : esc(f)}</option>`).join("")}</select>
                <select class="filter-select" id="kqlTableSel">${allTables.map((t) => `<option value="${esc(t)}" ${ctx.activeKqlTable === t ? "selected" : ""}>${t === "ALL" ? `All Tables (${allTables.length - 1})` : esc(t)}</option>`).join("")}</select>
              </div>
              <div class="pager">
                <span>Showing ${filteredRules.length ? (ctx.kqlPage - 1) * PAGE_SIZE + 1 : 0}–${Math.min(ctx.kqlPage * PAGE_SIZE, filteredRules.length)} of ${filteredRules.length}</span>
                <div style="display:flex;gap:6px;">
                  <button class="btn-sm" id="kqlPrev" ${ctx.kqlPage <= 1 ? "disabled" : ""}>← Prev</button>
                  <span style="padding:4px 8px;">Page ${ctx.kqlPage} / ${totalPages}</span>
                  <button class="btn-sm" id="kqlNext" ${ctx.kqlPage >= totalPages ? "disabled" : ""}>Next →</button>
                </div>
              </div>`
            : ""
        }
        ${bodyHtml || `<div class="inc-card">No KQL rules match your filters.</div>`}
      </section>
    </div>
  `;

  document.getElementById("toggleNewOnly")?.addEventListener("click", () => { ctx.kqlNewOnly = !ctx.kqlNewOnly; ctx.kqlPage = 1; renderKqlView(); });
  document.getElementById("modeRules")?.addEventListener("click", () => { ctx.kqlViewMode = "rules"; renderKqlView(); });
  document.getElementById("modeTables")?.addEventListener("click", () => { ctx.kqlViewMode = "tables"; renderKqlView(); });
  document.getElementById("copyStreamBtn")?.addEventListener("click", (e) => copyText(streamUrl, e.target as HTMLElement));
  document.getElementById("kqlSearchInput")?.addEventListener("change", (e) => { ctx.kqlSearch = (e.target as HTMLInputElement).value; ctx.kqlPage = 1; renderKqlView(); });
  document.getElementById("kqlPlatformSel")?.addEventListener("change", (e) => { ctx.activeKqlPlatform = (e.target as HTMLSelectElement).value; ctx.kqlPage = 1; renderKqlView(); });
  document.getElementById("kqlSurfaceSel")?.addEventListener("change", (e) => { ctx.activeKqlSurface = (e.target as HTMLSelectElement).value; ctx.kqlPage = 1; renderKqlView(); });
  document.getElementById("kqlFamilySel")?.addEventListener("change", (e) => { ctx.activeKqlFamily = (e.target as HTMLSelectElement).value; ctx.kqlPage = 1; renderKqlView(); });
  document.getElementById("kqlTableSel")?.addEventListener("change", (e) => { ctx.activeKqlTable = (e.target as HTMLSelectElement).value; ctx.kqlPage = 1; renderKqlView(); });
  document.getElementById("kqlPrev")?.addEventListener("click", () => { if (ctx.kqlPage > 1) { ctx.kqlPage--; renderKqlView(); } });
  document.getElementById("kqlNext")?.addEventListener("click", () => { if (ctx.kqlPage < totalPages) { ctx.kqlPage++; renderKqlView(); } });

  document.querySelectorAll(".copy-kql-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const r = ctx.kqlRules.find((x) => x.id === btn.getAttribute("data-id"));
      if (r) copyText(r.kql, btn as HTMLElement);
    });
  });
  document.querySelectorAll(".copy-shadow-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const r = ctx.kqlRules.find((x) => x.id === btn.getAttribute("data-id"));
      if (r) {
        const shadow = `// Shadow-Run Volume Estimator (7d Dry-Run before enabling Scheduled Alert)\n// Rule: ${r.id} — ${r.title}\n${r.kql}\n| summarize DailyHits = count() by bin(TimeGenerated, 1d)\n| order by TimeGenerated desc`;
        copyText(shadow, btn as HTMLElement, "Copied Shadow KQL!");
      }
    });
  });
  document.querySelectorAll(".copy-table-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const tb = tableBundles.find((x) => x.table === btn.getAttribute("data-table"));
      if (tb) copyText(tb.kql, btn as HTMLElement);
    });
  });
  document.querySelectorAll(".arm-kql-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const r = ctx.kqlRules.find((x) => x.id === btn.getAttribute("data-id"));
      if (r) exportSentinelArm(r);
    });
  });
}

function getFilteredIncidents(): Incident[] {
  return ctx.payload.incidents.filter(
    (i) =>
      (ctx.activeRegion === "ALL" || i.country_region === ctx.activeRegion) &&
      (ctx.activeIncidentSurface === "ALL" || (i.attack_surface || "Endpoint / Kernel") === ctx.activeIncidentSurface)
  );
}

function renderMapMarkers(incidents: Incident[]) {
  if (!ctx.map) return;
  ctx.markers.forEach((m) => m.remove());
  ctx.markers = [];
  for (const inc of incidents) {
    const coords = inc.coords || APAC_COORDS[inc.country_region] || APAC_COORDS.APAC;
    const color = inc.severity === "Critical" ? "#ef4444" : inc.severity === "High" ? "#f97316" : "#38bdf8";
    const marker = new maplibregl.Marker({ color })
      .setLngLat(coords)
      .setPopup(new maplibregl.Popup({ offset: 18 }).setHTML(`<strong>${esc(inc.victim)}</strong><br/>${esc(inc.country_region)} • ${esc(inc.attack_type)}`))
      .addTo(ctx.map);
    ctx.markers.push(marker);
  }
}

function renderPanels() {
  const filtered = getFilteredIncidents();
  renderMapMarkers(filtered);
  analysisWorker.postMessage({ incidents: filtered });

  const regions = ["ALL", ...Array.from(new Set(ctx.payload.incidents.map((i) => i.country_region))).sort()];
  const surfaces = ["ALL", ...Array.from(new Set(ctx.payload.incidents.map((i) => i.attack_surface || "Endpoint / Kernel"))).sort()];

  const pillsEl = document.getElementById("regionPills");
  if (pillsEl) {
    pillsEl.innerHTML = regions.map((r) => `<button class="pill ${ctx.activeRegion === r ? "active" : ""}" data-region="${esc(r)}">${r === "ALL" ? "All APAC" : esc(r)}</button>`).join("");
    pillsEl.querySelectorAll("button").forEach((btn) => btn.addEventListener("click", () => { ctx.activeRegion = btn.getAttribute("data-region") || "ALL"; renderPanels(); }));
  }
  const surfEl = document.getElementById("surfacePills");
  if (surfEl) {
    surfEl.innerHTML = surfaces.map((s) => `<button class="pill ${ctx.activeIncidentSurface === s ? "active" : ""}" data-surf="${esc(s)}">${s === "ALL" ? "All Attack Surfaces" : esc(s)}</button>`).join("");
    surfEl.querySelectorAll("button").forEach((btn) => btn.addEventListener("click", () => { ctx.activeIncidentSurface = btn.getAttribute("data-surf") || "ALL"; renderPanels(); }));
  }
  const listEl = document.getElementById("incidentFeed");
  if (listEl) {
    listEl.innerHTML = filtered
      .map(
        (inc) => `
      <div class="inc-card">
        <div class="inc-title">${esc(inc.victim)}</div>
        <div class="inc-tags">
          <span class="tag">${esc(inc.country_region)}</span>
          <span class="tag">${esc(inc.attack_type)}</span>
          ${inc.attack_surface ? `<span class="tag tag-surface">${esc(inc.attack_surface)}</span>` : ""}
          ${inc.mitre_technique ? `<span class="tag tag-mitre">MITRE: ${esc(inc.mitre_technique)}</span>` : ""}
          <span class="tag">${esc(inc.reported_date)}</span>
        </div>
        <div class="inc-summary">${esc(inc.summary)}</div>
        ${inc.articles.map((a) => `<a class="art-link" href="${esc(a.url)}" target="_blank" rel="noopener">[${esc(a.language)}] ${esc(a.title)} — ${esc(a.source)}</a>`).join("")}
      </div>`
      )
      .join("");
  }
}

function renderMapView() {
  const root = document.getElementById("mainContent")!;
  root.innerHTML = `
    <div class="container">
      <div class="layout">
        <div>
          <section class="panel"><h2>APAC Threat Map (MapLibre GL)</h2><div id="map"></div></section>
          <section class="panel"><h2>Observed Attack Types</h2><div id="attackBars"></div></section>
        </div>
        <section class="panel">
          <h2>Confirmed Incidents • MITRE &amp; Attack Surface</h2>
          <div class="pill-row" id="regionPills"></div>
          <div class="pill-row" id="surfacePills"></div>
          <div id="incidentFeed"></div>
        </section>
      </div>
    </div>
  `;
  ctx.map = new maplibregl.Map({
    container: "map",
    style: "https://basemaps.cartocdn.com/gl/dark-matter-gl-style/style.json",
    center: [118, 18],
    zoom: 3.1,
  });
  renderPanels();
}

analysisWorker.onmessage = (e: MessageEvent<{ byAttack: Record<string, number> }>) => {
  const entries = Object.entries(e.data.byAttack).sort((a, b) => b[1] - a[1]);
  const max = entries[0]?.[1] || 1;
  const el = document.getElementById("attackBars");
  if (el) {
    el.innerHTML = entries
      .map(([k, v]) => `<div class="bar-row"><div>${esc(k)}</div><div class="bar-track"><div class="bar-fill" style="width:${Math.round((v / max) * 100)}%"></div></div><div style="text-align:right;color:var(--muted)">${v}</div></div>`)
      .join("");
  }
};

function renderPurpleView() {
  const root = document.getElementById("mainContent")!;
  let bodyHtml = "";

  if (ctx.purpleSubTab === "recon") {
    const pb = buildScopedReconPlaybook(ctx.reconDomain || "example.com.hk", ctx.reconOrg, ctx.reconAsn);
    bodyHtml = `
      <div class="filter-bar">
        <input class="search-box" id="reconDomainIn" value="${esc(ctx.reconDomain)}" placeholder="Authorized Target Domain (e.g. corp.com.hk)" />
        <input class="search-box" id="reconOrgIn" value="${esc(ctx.reconOrg)}" placeholder="Org Name (optional)" />
        <input class="search-box" id="reconAsnIn" value="${esc(ctx.reconAsn)}" placeholder="ASN (e.g. AS4515)" />
        <button class="btn-sm btn-accent" id="reconApplyBtn">Generate Scoped Playbook</button>
      </div>
      <div class="inc-tags" style="margin-bottom:12px;">
        <span class="tag tag-surface">Root Label: ${esc(pb.root_label)}</span>
        <span class="tag">${pb.bucket_candidates.length} APAC Bucket Candidates</span>
        <span class="tag">${pb.shodan_dorks.length} Scoped Shodan/Censys Dorks</span>
      </div>
      ${pb.steps
        .map(
          (st) => `
        <div class="inc-card">
          <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;">
            <div class="inc-title">${esc(st.phase)} • ${esc(st.title)}</div>
            <div style="display:flex;gap:6px;">
              <button class="btn-sm copy-recon-cmd" data-id="${esc(st.id)}">Copy Command</button>
              <button class="btn-sm copy-recon-kql" data-id="${esc(st.id)}">Copy Sentinel KQL</button>
            </div>
          </div>
          <div class="inc-tags">
            <span class="tag tag-surface">${esc(st.attack_surface)}</span>
            <span class="tag tag-mitre">${esc(st.mitre_techniques.join(", "))}</span>
            <span class="tag">${esc(st.authorization_scope)}</span>
          </div>
          <div class="inc-summary">${esc(st.description)}</div>
          <pre class="kql-code">// Authorized Command (${esc(st.skill_source)})\n${esc(st.command)}\n\n// Paired Microsoft Sentinel Counter-Detection\n${esc(st.sentinel_kql)}</pre>
        </div>`
        )
        .join("")}
      <div class="inc-card">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;">
          <div class="inc-title">Scoped Shodan / Censys / urlscan Dorks (${pb.shodan_dorks.length})</div>
          <button class="btn-sm" id="copyAllScopedDorks">Copy All Dorks</button>
        </div>
        <pre class="kql-code">${pb.shodan_dorks.map((d) => `[${d.platform}] ${d.query}   // ${d.label}`).join("\n")}</pre>
      </div>`;
  } else if (ctx.purpleSubTab === "endpoint") {
    bodyHtml = ENDPOINT_HUNT_PHASES.map(
      (ph) => `
      <div class="inc-card">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;">
          <div class="inc-title">Phase ${ph.phase}: ${esc(ph.name)} (${esc(ph.id)})</div>
          <div style="display:flex;gap:6px;">
            <button class="btn-sm copy-ep-win" data-id="${esc(ph.id)}">Copy Win Cmd</button>
            <button class="btn-sm copy-ep-nix" data-id="${esc(ph.id)}">Copy Linux/macOS</button>
            <button class="btn-sm copy-ep-kql" data-id="${esc(ph.id)}">Copy Sentinel KQL</button>
          </div>
        </div>
        <div class="inc-tags">
          <span class="tag tag-mitre">MITRE: ${esc(ph.mitre_techniques.join(", "))}</span>
          <span class="tag">Tables: ${esc(ph.sentinel_tables.join(", "))}</span>
          <span class="tag">T1 Coverage: ${ph.t1_coverage_pct}% • T2: ${ph.t2_coverage_pct}%</span>
        </div>
        <div class="inc-summary"><strong>Blind Spots (T1):</strong> ${esc(ph.blind_spots.t1_only)}</div>
        <pre class="kql-code">// Windows Read-Only Hunt\n${esc(ph.windows_cmd)}\n\n// Linux / macOS Read-Only Hunt\n${esc(ph.linux_macos_cmd)}\n\n// Microsoft Sentinel KQL\n${esc(ph.sentinel_kql)}</pre>
      </div>`
    ).join("");
  } else {
    const res = triageArtifactText(ctx.triageInput);
    bodyHtml = `
      <div class="inc-card">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:8px;">
          <div class="inc-title">Offline Burp NDJSON &amp; Header-Harvest Triage (100% In-Browser • Zero Upload)</div>
          <div style="display:flex;gap:6px;">
            <button class="btn-sm" id="loadSampleBurp">Load Sample NDJSON</button>
            <button class="btn-sm btn-accent" id="runTriageBtn">Run Triage</button>
          </div>
        </div>
        <textarea id="triageTextarea" class="search-box" style="width:100%;min-height:130px;font-family:monospace;">${esc(ctx.triageInput)}</textarea>
        <div class="inc-tags" style="margin-top:10px;">
          <span class="tag">Parsed: ${res.parsed_records}</span>
          <span class="tag tag-new">Actionable: ${res.summary.actionable}</span>
          <span class="tag tag-family">Needs Info: ${res.summary.needs_verification}</span>
          <span class="tag">Noise Filtered: ${res.summary.noise_filtered}</span>
          <span class="tag">Tentative Flagged: ${res.summary.tentative_flagged}</span>
        </div>
      </div>
      ${res.findings
        .map(
          (f) => `
        <div class="inc-card">
          <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;">
            <div class="inc-title">[${esc(f.verdict.toUpperCase())}] ${esc(f.title)}</div>
            <button class="btn-sm copy-triage-kql" data-id="${esc(f.id)}">Copy Sentinel KQL</button>
          </div>
          <div class="inc-tags">
            <span class="tag">Impact: ${esc(f.impact_severity)}</span>
            <span class="tag">Confidence: ${esc(f.confidence)}</span>
            <span class="tag tag-surface">${esc(f.attack_surface)}</span>
            <span class="tag tag-mitre">${esc(f.mitre_techniques.join(", "))}</span>
            <span class="tag">Tables: ${esc(f.recommended_sentinel_tables.join(", "))}</span>
          </div>
          <div class="inc-summary">${esc(f.target)} — ${esc(f.rationale)}</div>
          <pre class="kql-code">${esc(f.sentinel_kql)}</pre>
        </div>`
        )
        .join("")}`;
  }

  root.innerHTML = `
    <div class="container">
      <div class="stream-banner">
        <div><strong>Purple Team &amp; Authorized Recon Hub</strong> — Infused from <code>external-enumeration</code>, <code>cloud-bucket-brute</code>, <code>endpoint-threat-hunt</code>, <code>burpsuite-project-parser</code> &amp; <code>free-triager</code></div>
      </div>
      <section class="panel">
        <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;margin-bottom:14px;">
          <h2 style="margin:0;">Authorized Offensive-to-Sentinel Playbooks</h2>
          <div class="nav-tabs">
            <button class="pill ${ctx.purpleSubTab === "recon" ? "active" : ""}" id="subRecon">External ASM &amp; APAC Buckets</button>
            <button class="pill ${ctx.purpleSubTab === "endpoint" ? "active" : ""}" id="subEndpoint">Endpoint 8-Phase Hunt (${ENDPOINT_HUNT_PHASES.length})</button>
            <button class="pill ${ctx.purpleSubTab === "triage" ? "active" : ""}" id="subTriage">Offline Burp / Recon Triage</button>
          </div>
        </div>
        ${bodyHtml}
      </section>
    </div>
  `;

  document.getElementById("subRecon")?.addEventListener("click", () => { ctx.purpleSubTab = "recon"; renderPurpleView(); });
  document.getElementById("subEndpoint")?.addEventListener("click", () => { ctx.purpleSubTab = "endpoint"; renderPurpleView(); });
  document.getElementById("subTriage")?.addEventListener("click", () => { ctx.purpleSubTab = "triage"; renderPurpleView(); });

  document.getElementById("reconApplyBtn")?.addEventListener("click", () => {
    ctx.reconDomain = (document.getElementById("reconDomainIn") as HTMLInputElement)?.value.trim() || "example.com.hk";
    ctx.reconOrg = (document.getElementById("reconOrgIn") as HTMLInputElement)?.value.trim() || "";
    ctx.reconAsn = (document.getElementById("reconAsnIn") as HTMLInputElement)?.value.trim() || "";
    renderPurpleView();
  });

  if (ctx.purpleSubTab === "recon") {
    const pb = buildScopedReconPlaybook(ctx.reconDomain || "example.com.hk", ctx.reconOrg, ctx.reconAsn);
    document.querySelectorAll(".copy-recon-cmd").forEach((btn) =>
      btn.addEventListener("click", () => {
        const st = pb.steps.find((x) => x.id === btn.getAttribute("data-id"));
        if (st) copyText(st.command, btn as HTMLElement);
      })
    );
    document.querySelectorAll(".copy-recon-kql").forEach((btn) =>
      btn.addEventListener("click", () => {
        const st = pb.steps.find((x) => x.id === btn.getAttribute("data-id"));
        if (st) copyText(st.sentinel_kql, btn as HTMLElement);
      })
    );
    document.getElementById("copyAllScopedDorks")?.addEventListener("click", (e) =>
      copyText(pb.shodan_dorks.map((d) => `[${d.platform}] ${d.query}`).join("\n"), e.target as HTMLElement)
    );
  } else if (ctx.purpleSubTab === "endpoint") {
    document.querySelectorAll(".copy-ep-win").forEach((btn) =>
      btn.addEventListener("click", () => {
        const ph = ENDPOINT_HUNT_PHASES.find((x) => x.id === btn.getAttribute("data-id"));
        if (ph) copyText(ph.windows_cmd, btn as HTMLElement);
      })
    );
    document.querySelectorAll(".copy-ep-nix").forEach((btn) =>
      btn.addEventListener("click", () => {
        const ph = ENDPOINT_HUNT_PHASES.find((x) => x.id === btn.getAttribute("data-id"));
        if (ph) copyText(ph.linux_macos_cmd, btn as HTMLElement);
      })
    );
    document.querySelectorAll(".copy-ep-kql").forEach((btn) =>
      btn.addEventListener("click", () => {
        const ph = ENDPOINT_HUNT_PHASES.find((x) => x.id === btn.getAttribute("data-id"));
        if (ph) copyText(ph.sentinel_kql, btn as HTMLElement);
      })
    );
  } else {
    document.getElementById("loadSampleBurp")?.addEventListener("click", () => { ctx.triageInput = SAMPLE_BURP_NDJSON; renderPurpleView(); });
    document.getElementById("runTriageBtn")?.addEventListener("click", () => {
      ctx.triageInput = (document.getElementById("triageTextarea") as HTMLTextAreaElement)?.value || "";
      renderPurpleView();
    });
    const res = triageArtifactText(ctx.triageInput);
    document.querySelectorAll(".copy-triage-kql").forEach((btn) =>
      btn.addEventListener("click", () => {
        const f = res.findings.find((x) => x.id === btn.getAttribute("data-id"));
        if (f) copyText(f.sentinel_kql, btn as HTMLElement);
      })
    );
  }
}

function runChatOpsCommand(raw: string): string {
  const cmdLine = raw.trim();
  if (!cmdLine) return "Enter a command (type 'help').";
  const [cmd, ...rest] = cmdLine.split(/\s+/);
  const arg = rest.join(" ").toLowerCase();

  if (cmd === "help") {
    return "Commands: status | tasks | gaps | loops | proposals | kql <term> | ioc <term>";
  }
  if (cmd === "status") {
    const fc = opsOverview?.frozen_counts || {};
    return `Incidents=${fc.apac_incidents ?? ctx.payload.incidents.length}, KQL=${fc.kql_rules ?? ctx.kqlRules.length}, IOCs=${fc.iocs ?? ctx.iocStream.iocs.length}, Experience=${agentOpsState?.metrics?.experience_active_entries ?? 0}, RouterSaved=${agentOpsState?.metrics?.router_calls_saved_passthrough ?? 0}, Loops=${agentOpsState?.metrics?.forced_loop_runs ?? 0}`;
  }
  if (cmd === "tasks") {
    const tasks = agentOpsState?.tasks || [];
    if (!tasks.length) return "No externalized tasks published yet. Run: npm run ops:patrol";
    return tasks.map((t) => `[${t.id}] ${t.category} -> ${t.topic_owner} (runs=${t.run_count}, passthrough=${t.passthrough_hits}, verdict=${t.verdict})`).join("\n");
  }
  if (cmd === "gaps") {
    const gaps = opsOverview?.coverage_gaps || [];
    return gaps.length ? `Coverage gaps (${gaps.length}):\n- ${gaps.join("\n- ")}` : "Zero coverage gaps reported.";
  }
  if (cmd === "loops") {
    const loops = agentOpsState?.recent_loops || [];
    if (!loops.length) return "No dual-layer loop runs yet. Run: npm run ops:loop";
    return loops.map((l) => `[${l.run_id}] ${l.target} | passes=${l.total_passes_executed} (captain_reruns=${l.captain_reruns_triggered}) | models=${l.models_used.join("->")} | leaked=${l.prior_conclusions_leaked}`).join("\n");
  }
  if (cmd === "proposals") {
    const props = ruleHardening?.proposals || [];
    if (!props.length) return "No rule-hardening proposals yet. Run: npm run ops:compact";
    return props.map((p) => `[${p.pattern}] ${p.matched_rule_count} rules matched | ${p.surface}`).join("\n");
  }
  if (cmd === "kql") {
    if (!arg) return "Usage: kql <search term>";
    const hits = ctx.kqlRules.filter((r) => `${r.id} ${r.title} ${r.attack_surface}`.toLowerCase().includes(arg)).slice(0, 6);
    return hits.length ? hits.map((r) => `[${r.id}] ${r.title} (${r.attack_surface})`).join("\n") : `No KQL rules matched "${arg}".`;
  }
  if (cmd === "ioc") {
    if (!arg) return "Usage: ioc <search term>";
    const hits = ctx.iocStream.iocs.filter((i) => `${i.value} ${i.threat_family} ${i.type}`.toLowerCase().includes(arg)).slice(0, 6);
    return hits.length ? hits.map((i) => `[${i.type}] ${i.value} (${i.threat_family})`).join("\n") : `No IOCs matched "${arg}".`;
  }
  return `Unknown command "${cmd}". Type 'help'.`;
}

function renderAiOpsView() {
  const root = document.getElementById("mainContent")!;
  const ov = opsOverview;
  const st = agentOpsState;
  const rh = ruleHardening;
  const counts = ov?.frozen_counts || {};
  const tasks = st?.tasks || [];
  const loops = st?.recent_loops || [];
  const proposals = rh?.proposals || [];
  const pillars = st?.architecture?.pillars || [
    "Multi-Trigger (Hourly/2h Patrol + CLI + Webhook)",
    "Captain/Worker Parallel Dispatch",
    "Harness + Skills + Deterministic Gate",
    "No-RAG Compounding Memory (triage-experience.md)",
    "Externalized Task State (data/tasks/*.json)",
    "Human-in-the-Loop Escalation (read_only_mode)",
  ];

  root.innerHTML = `
    <div class="container">
      <section class="panel">
        <div style="display:flex;justify-content:space-between;align-items:flex-start;flex-wrap:wrap;gap:12px;">
          <div>
            <div style="font-size:0.72rem;letter-spacing:0.12em;text-transform:uppercase;color:var(--gold-soft);">AI-NATIVE OPS OVERVIEW • SCRIPTS DO MATH, AGENT DOES PROSE</div>
            <h2 style="margin:6px 0 8px;">${esc(ov?.headline_verdict || "Ops Overview ready — run npm run ops:overview to freeze numbers.")}</h2>
            <div style="font-size:0.86rem;color:var(--muted);">${esc(ov?.generated_by || "reporting-agent")} • Contract: <code>${esc(ov?.separation_contract || "scripts-do-math / reporting-agent-does-prose")}</code></div>
          </div>
          <div style="display:flex;gap:8px;flex-wrap:wrap;">
            <span class="tag ${ov?.numbers_verified ? "tag-new" : ""}">NUMBERS VERIFIED: ${ov?.numbers_verified ? "PASS" : "PENDING"}</span>
            <span class="tag tag-surface">GATE: ${esc(ov?.gate_status || gateEvidence?.status || "PENDING")}</span>
            <a class="btn-sm" href="./ops-overview-facts.json" target="_blank" style="text-decoration:none;">ops-overview-facts.json</a>
            <a class="btn-sm" href="./ops-overview.json" target="_blank" style="text-decoration:none;">ops-overview.json</a>
          </div>
        </div>
        <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px;margin-top:16px;">
          <div class="inc-card"><div class="orb-step">INCIDENTS</div><div style="font-size:1.35rem;font-weight:700;">${counts.apac_incidents ?? ctx.payload.incidents.length}</div></div>
          <div class="inc-card"><div class="orb-step">KQL RULES</div><div style="font-size:1.35rem;font-weight:700;">${counts.kql_rules ?? ctx.kqlRules.length}</div></div>
          <div class="inc-card"><div class="orb-step">EXP MEMORY (NO RAG)</div><div style="font-size:1.35rem;font-weight:700;">${st?.metrics?.experience_active_entries ?? counts.experience_active_entries ?? 0}</div></div>
          <div class="inc-card"><div class="orb-step">ROUTER CALLS SAVED</div><div style="font-size:1.35rem;font-weight:700;color:var(--green);">${st?.metrics?.router_calls_saved_passthrough ?? counts.router_calls_saved ?? 0}</div></div>
          <div class="inc-card"><div class="orb-step">EXTERNALIZED TASKS</div><div style="font-size:1.35rem;font-weight:700;">${st?.metrics?.externalized_tasks ?? tasks.length}</div></div>
          <div class="inc-card"><div class="orb-step">DUAL-LOOP RUNS</div><div style="font-size:1.35rem;font-weight:700;">${st?.metrics?.forced_loop_runs ?? loops.length}</div></div>
        </div>
        ${ov ? `
        <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:10px;margin-top:14px;">
          <div class="inc-card"><strong>Priority Signals</strong><div class="inc-summary">${esc(ov.sections.confirmed_or_priority)}</div></div>
          <div class="inc-card"><strong>Human Review Queue</strong><div class="inc-summary">${esc(ov.sections.human_review_queue)}</div></div>
          <div class="inc-card"><strong>No-RAG Noise Reduction</strong><div class="inc-summary">${esc(ov.sections.baseline_and_noise_reduction)}</div></div>
          <div class="inc-card"><strong>Patrol &amp; Coverage Gaps</strong><div class="inc-summary">${esc(ov.sections.patrol_and_gaps)}</div></div>
        </div>` : ""}
      </section>

      <section class="panel" style="margin-top:14px;">
        <h2>6-Pillar Multi-Agent SecOps Architecture &amp; Externalized Tasks</h2>
        <div style="display:flex;flex-wrap:wrap;gap:6px;margin-bottom:14px;">
          ${pillars.map((p) => `<span class="tag tag-family">${esc(p)}</span>`).join("")}
        </div>
        ${tasks.length ? `
        <div class="ioc-table-wrap">
          <table class="ioc-table">
            <thead><tr><th>Task ID</th><th>Category</th><th>Subscribed Worker</th><th>Workers Used</th><th>Runs</th><th>Pass-through Saved</th><th>Verdict</th></tr></thead>
            <tbody>
              ${tasks.map((t) => `
                <tr>
                  <td><code>${esc(t.id)}</code></td>
                  <td><span class="tag">${esc(t.category)}</span></td>
                  <td><code>${esc(t.topic_owner)}</code></td>
                  <td>${esc(t.workers_used.join(", "))}</td>
                  <td>${t.run_count}</td>
                  <td><span class="tag tag-new">${t.passthrough_hits} saved</span></td>
                  <td>${esc(t.verdict)}${t.human_review_required ? " • HITL" : ""}</td>
                </tr>
              `).join("")}
            </tbody>
          </table>
        </div>` : `<div class="inc-summary">No externalized tasks published yet. Run <code>npm run ops:patrol</code> to generate <code>public/agent-ops-state.json</code>.</div>`}
      </section>

      <section class="panel" style="margin-top:14px;">
        <h2>Dual-Layer Forced Loop Explorer (Multi-Model • Zero Prior Conclusions)</h2>
        ${loops.length ? loops.slice(0, 2).map((l) => `
          <div class="inc-card" style="margin-bottom:10px;">
            <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;">
              <strong><code>${esc(l.run_id)}</code> — ${esc(l.target)}</strong>
              <div style="display:flex;gap:6px;flex-wrap:wrap;">
                <span class="tag tag-surface">Models: ${esc(l.models_used.join(" → "))}</span>
                <span class="tag ${l.prior_conclusions_leaked ? "" : "tag-new"}">Prior Conclusions Leaked: ${String(l.prior_conclusions_leaked)}</span>
                <span class="tag">Captain Re-runs: ${l.captain_reruns_triggered}</span>
              </div>
            </div>
            <div style="font-size:0.8rem;color:var(--muted);margin:6px 0;">Safety Policy: ${esc(l.safety_policy)}</div>
            <div class="ioc-table-wrap">
              <table class="ioc-table">
                <thead><tr><th>Pass</th><th>Layer</th><th>Model</th><th>Role</th><th>Depth</th><th>Carried Forward</th><th>Conclusion Stripped</th></tr></thead>
                <tbody>
                  ${l.passes.map((p) => `
                    <tr>
                      <td><code>${esc(String(p.pass))}</code></td>
                      <td>${esc(p.layer)}</td>
                      <td><code>${esc(p.model)}</code></td>
                      <td>${esc(p.role)}</td>
                      <td>${p.depth_score.toFixed(2)}</td>
                      <td>R:${p.carried_forward_counts.routes} E:${p.carried_forward_counts.endpoints} P:${p.carried_forward_counts.params} I:${p.carried_forward_counts.iocs}</td>
                      <td>${p.discarded_conclusion ? "YES" : "NO"}</td>
                    </tr>
                  `).join("")}
                </tbody>
              </table>
            </div>
          </div>
        `).join("") : `<div class="inc-summary">No forced dual-layer loops published yet. Run <code>npm run ops:loop</code>.</div>`}
      </section>

      <section class="panel" style="margin-top:14px;">
        <h2>Compounding Experience Memory &amp; Rule-Hardening Flywheel (<code>data/triage-experience.md</code>)</h2>
        ${proposals.length ? proposals.map((p) => `
          <div class="inc-card" style="margin-bottom:10px;">
            <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;">
              <div><strong><code>${esc(p.pattern)}</code></strong> • <span class="tag">${esc(p.surface)}</span> <span class="tag tag-family">${p.matched_rule_count} rules matched</span></div>
              <button class="btn-sm copy-rhp-kql" data-id="${esc(p.id)}">Copy Hardened KQL Diff</button>
            </div>
            <div class="inc-summary" style="margin-top:6px;">${esc(p.benign_context)}</div>
            <pre class="code-box" style="margin-top:8px;"><code>${esc(p.proposed_kql_diff)}</code></pre>
          </div>
        `).join("") : `<div class="inc-summary">Run <code>npm run ops:compact</code> to generate rule-hardening proposals from <code>data/triage-experience.md</code>.</div>`}
      </section>

      <section class="panel" style="margin-top:14px;">
        <h2>Interactive Chat Ops Control Plane (Client-Side Inspector)</h2>
        <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:10px;">
          <input class="search-box" id="chatOpsInput" style="flex:1;min-width:240px;" value="${esc(ctx.aiOpsInput)}" placeholder="Type command: status | tasks | gaps | loops | proposals | kql webshell | ioc ivanti" />
          <button class="btn-sm btn-accent" id="chatOpsRunBtn">Run</button>
        </div>
        <div style="display:flex;flex-direction:column;gap:8px;">
          ${ctx.aiOpsLog.slice().reverse().slice(0, 6).map((item) => `
            <div class="inc-card">
              <div style="font-size:0.75rem;color:var(--gold-soft);font-family:monospace;">$ ${esc(item.cmd)}</div>
              <pre style="margin:6px 0 0;white-space:pre-wrap;font-size:0.8rem;color:#e2e8f0;">${esc(item.out)}</pre>
            </div>
          `).join("")}
        </div>
      </section>
    </div>
  `;

  document.querySelectorAll(".copy-rhp-kql").forEach((btn) =>
    btn.addEventListener("click", () => {
      const p = proposals.find((x) => x.id === btn.getAttribute("data-id"));
      if (p) copyText(p.proposed_kql_diff, btn as HTMLElement);
    })
  );

  const execChat = () => {
    const inputEl = document.getElementById("chatOpsInput") as HTMLInputElement | null;
    const cmd = inputEl?.value.trim() || "";
    if (!cmd) return;
    ctx.aiOpsLog.push({ cmd, out: runChatOpsCommand(cmd) });
    ctx.aiOpsInput = "";
    renderAiOpsView();
  };
  document.getElementById("chatOpsRunBtn")?.addEventListener("click", execChat);
  document.getElementById("chatOpsInput")?.addEventListener("keydown", (e) => {
    if ((e as KeyboardEvent).key === "Enter") execChat();
  });
}

function renderShell() {
  const app = document.getElementById("app")!;
  const newKqlCount = ctx.kqlRules.filter((r) => r.is_new).length;
  const actorCount = groupThreatActors().length;

  app.innerHTML = `
    <header class="topbar">
      <div class="brand-mono" style="cursor:pointer" id="brandHome">
        <span class="dot-gold"></span>
        <span>APAC CYBER INTEL / SOC</span>
      </div>
      <div class="nav-tabs">
        <button class="tab-btn ${ctx.activeTab === "home" ? "active" : ""}" id="tabHome">Overview</button>
        <button class="tab-btn ${ctx.activeTab === "aiops" ? "active" : ""}" id="tabAiOps">AI SecOps &amp; Loops</button>
        <button class="tab-btn ${ctx.activeTab === "kql" ? "active" : ""}" id="tabKql">Sentinel KQL (${ctx.kqlRules.length})${newKqlCount ? ` • ${newKqlCount} NEW` : ""}</button>
        <button class="tab-btn ${ctx.activeTab === "ioc" ? "active" : ""}" id="tabIoc">Full IOC List &amp; Shodan (${ctx.iocStream.iocs.length})</button>
        <button class="tab-btn ${ctx.activeTab === "actors" ? "active" : ""}" id="tabActors">Threat Actors &amp; Infra (${actorCount})</button>
        <button class="tab-btn ${ctx.activeTab === "purple" ? "active" : ""}" id="tabPurple">Purple Team &amp; Recon</button>
        <button class="tab-btn ${ctx.activeTab === "map" ? "active" : ""}" id="tabMap">APAC Map (${ctx.payload.incidents.length})</button>
      </div>
    </header>
    <div id="mainContent"></div>
  `;

  document.getElementById("brandHome")?.addEventListener("click", () => { ctx.activeTab = "home"; renderShell(); });
  document.getElementById("tabHome")?.addEventListener("click", () => { ctx.activeTab = "home"; renderShell(); });
  document.getElementById("tabAiOps")?.addEventListener("click", () => { ctx.activeTab = "aiops"; renderShell(); });
  document.getElementById("tabKql")?.addEventListener("click", () => { ctx.activeTab = "kql"; renderShell(); });
  document.getElementById("tabIoc")?.addEventListener("click", () => { ctx.activeTab = "ioc"; renderShell(); });
  document.getElementById("tabActors")?.addEventListener("click", () => { ctx.activeTab = "actors"; renderShell(); });
  document.getElementById("tabPurple")?.addEventListener("click", () => { ctx.activeTab = "purple"; renderShell(); });
  document.getElementById("tabMap")?.addEventListener("click", () => { ctx.activeTab = "map"; renderShell(); });

  if (ctx.activeTab === "home") renderHomeView();
  else if (ctx.activeTab === "aiops") renderAiOpsView();
  else if (ctx.activeTab === "kql") renderKqlView();
  else if (ctx.activeTab === "ioc") renderIocView();
  else if (ctx.activeTab === "actors") renderActorsView();
  else if (ctx.activeTab === "purple") renderPurpleView();
  else renderMapView();
}

window.addEventListener("keydown", (e) => {
  if (e.key === "/" && document.activeElement?.tagName !== "INPUT") {
    e.preventDefault();
    if (ctx.activeTab === "home") {
      ctx.activeTab = "kql";
      renderShell();
    }
    const input = document.querySelector<HTMLInputElement>(".search-box");
    input?.focus();
  }
});

async function init() {
  const [payload, kqlStream, iocStream, gate, kusto, overview, agentState, proposals] = await Promise.all([
    hydrateBootstrap(),
    hydrateKqlStream(),
    hydrateIocStream(),
    hydrateGateEvidence(),
    hydrateKustoEvidence(),
    hydrateOptionalJson<OpsOverviewPayload>("ops-overview.json"),
    hydrateOptionalJson<AgentOpsStatePayload>("agent-ops-state.json"),
    hydrateOptionalJson<RuleHardeningPayload>("rule-hardening-proposals.json"),
  ]);
  ctx.payload = payload;
  ctx.kqlRules = kqlStream.detections;
  ctx.mergedByTable = kqlStream.merged_by_table;
  ctx.iocStream = iocStream;
  gateEvidence = gate;
  kustoEvidence = kusto;
  opsOverview = overview;
  agentOpsState = agentState;
  ruleHardening = proposals;
  renderShell();
}

init();
