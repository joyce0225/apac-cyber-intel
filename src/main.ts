import "maplibre-gl/dist/maplibre-gl.css";
import "./styles.css";
import maplibregl from "maplibre-gl";
import { APAC_COORDS, type BootstrapPayload, type Incident } from "./types.js";
import { SAMPLE_BOOTSTRAP } from "./data/sample-incidents.js";
import { SENTINEL_KQL_DETECTIONS, type KqlDetection } from "./data/kql-detections.js";
import { FALLBACK_IOC_STREAM, type IocEntry, type IocStreamPayload } from "./data/ioc-patterns.js";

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
  activeTab: "home" | "map" | "kql" | "ioc" | "actors";
  kqlViewMode: "rules" | "tables";
  iocSubTab: "full" | "shodan" | "patterns" | "skills";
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
  for (const endpoint of ["/api/bootstrap", "./bootstrap.json"]) {
    try {
      const res = await fetch(endpoint);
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
  for (const endpoint of ["./kql-stream.json", "/api/kql"]) {
    try {
      const res = await fetch(endpoint);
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
  try {
    const res = await fetch("./ioc-stream.json");
    if (res.ok) {
      const data = (await res.json()) as IocStreamPayload;
      if (Array.isArray(data?.iocs) && data.iocs.length > 0) return data;
    }
  } catch {
    // fallback
  }
  return FALLBACK_IOC_STREAM;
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

function renderHomeView() {
  const root = document.getElementById("mainContent")!;
  const newKqlCount = ctx.kqlRules.filter((r) => r.is_new).length;
  const totalArticles = ctx.payload.meta.raw_articles_ingested || ctx.payload.incidents.length;
  const totalIocs = ctx.iocStream.iocs.length;
  const totalShodan = ctx.iocStream.shodan_hunts.length;
  const actors = groupThreatActors();
  const verifiedDate = (ctx.payload.meta.generated_at || new Date().toISOString()).slice(0, 10);

  root.innerHTML = `
    <section class="hero-wrap">
      <div>
        <div class="eyebrow">APAC SOC COMMAND • SENTINEL-ONLY STREAM • SYNCED ${esc(verifiedDate)}</div>
        <h1 class="hero-title">Defend at <em>machine</em> speed.</h1>
        <p class="hero-sub">
          Automated 2-hour ingestion of <strong>${ctx.kqlRules.length.toLocaleString()} Microsoft Sentinel KQL detections</strong>,
          <strong>${totalIocs.toLocaleString()} live IOCs</strong>, <strong>${totalShodan} Shodan infra hunts</strong>, and
          <strong>${actors.length} threat-actor / offensive-AI profiles</strong> — deduplicated, MITRE-mapped, and ready to paste into Sentinel.
        </p>
        <div class="hero-ctas">
          <button class="cta-light" id="heroBrowseKql">
            Browse ${ctx.kqlRules.length.toLocaleString()} KQL Rules <span class="kbd-hint">/</span>
          </button>
          <button class="cta-dark" id="heroCopyBlocklist">Copy Full IOC Blocklist (${totalIocs})</button>
          <button class="cta-dark" id="heroOpenActors">Threat Actors &amp; Infra (${actors.length})</button>
        </div>
        <div class="live-ticker">
          <span><span class="tag tag-new">AUTO-SYNC 2H</span></span>
          <span><strong>${newKqlCount}</strong> NEW KQL (7d)</span>
          <span><strong>${ctx.payload.incidents.length}</strong> APAC Incidents</span>
          <span><strong>${ctx.iocStream.attack_patterns.length}</strong> MITRE Patterns</span>
        </div>
      </div>

      <div class="orbital-card">
        <svg class="orbital-svg" viewBox="0 0 460 370" fill="none" xmlns="http://www.w3.org/2000/svg">
          <defs>
            <radialGradient id="gBlue" cx="50%" cy="50%" r="50%">
              <stop offset="0%" stop-color="#bae6fd" stop-opacity="1"/>
              <stop offset="55%" stop-color="#38bdf8" stop-opacity="0.65"/>
              <stop offset="100%" stop-color="#38bdf8" stop-opacity="0"/>
            </radialGradient>
            <radialGradient id="gGold" cx="50%" cy="50%" r="50%">
              <stop offset="0%" stop-color="#fef08a" stop-opacity="1"/>
              <stop offset="55%" stop-color="#f59e0b" stop-opacity="0.7"/>
              <stop offset="100%" stop-color="#f59e0b" stop-opacity="0"/>
            </radialGradient>
          </defs>

          <!-- Animated connector paths -->
          <path class="flow-line" d="M125 78 C220 82, 240 135, 330 150" stroke="#38bdf8" stroke-width="2" opacity="0.85"/>
          <path class="flow-line" d="M330 150 C250 185, 225 225, 135 250" stroke="#f59e0b" stroke-width="2" opacity="0.85"/>
          <path class="flow-line" d="M135 250 C225 268, 255 295, 325 312" stroke="#38bdf8" stroke-width="2" opacity="0.85"/>

          <!-- 01 INGEST -->
          <g class="node-glow" style="cursor:pointer" id="nodeIngest">
            <ellipse cx="125" cy="78" rx="52" ry="22" stroke="#38bdf8" stroke-opacity="0.35" transform="rotate(-14 125 78)"/>
            <circle cx="125" cy="78" r="28" fill="url(#gBlue)"/>
            <circle cx="125" cy="78" r="14" stroke="#e0f2fe" stroke-width="1.2" fill="rgba(56,189,248,0.25)"/>
            <text x="125" y="118" text-anchor="middle" fill="#94a3b8" font-family="monospace" font-size="10" letter-spacing="2">01 INGEST</text>
            <rect x="65" y="126" width="120" height="22" rx="11" fill="#0f172a" stroke="#1e293b"/>
            <text x="125" y="140" text-anchor="middle" fill="#7dd3fc" font-family="monospace" font-size="11">feeds ${totalArticles.toLocaleString()}</text>
          </g>

          <!-- 02 EXTRACT -->
          <g class="node-glow" style="cursor:pointer" id="nodeExtract">
            <ellipse cx="330" cy="150" rx="56" ry="24" stroke="#38bdf8" stroke-opacity="0.35" transform="rotate(14 330 150)"/>
            <circle cx="330" cy="150" r="30" fill="url(#gBlue)"/>
            <circle cx="330" cy="150" r="15" stroke="#e0f2fe" stroke-width="1.2" fill="rgba(56,189,248,0.25)"/>
            <text x="330" y="192" text-anchor="middle" fill="#94a3b8" font-family="monospace" font-size="10" letter-spacing="2">02 EXTRACT</text>
            <rect x="262" y="200" width="136" height="22" rx="11" fill="#0f172a" stroke="#f59e0b" stroke-opacity="0.6"/>
            <text x="330" y="214" text-anchor="middle" fill="#fcd34d" font-family="monospace" font-size="11">iocs ${totalIocs.toLocaleString()} • shodan ${totalShodan}</text>
          </g>

          <!-- 03 DETECT -->
          <g class="node-glow" style="cursor:pointer" id="nodeDetect">
            <ellipse cx="135" cy="250" rx="68" ry="26" stroke="#f59e0b" stroke-opacity="0.55"/>
            <circle cx="135" cy="250" r="32" fill="url(#gGold)"/>
            <circle cx="135" cy="250" r="15" stroke="#fef9c3" stroke-width="1.3" fill="rgba(245,158,11,0.35)"/>
            <text x="135" y="294" text-anchor="middle" fill="#fde68a" font-family="monospace" font-size="10" letter-spacing="2">03 DETECT</text>
            <rect x="64" y="302" width="142" height="22" rx="11" fill="#0f172a" stroke="#1e293b"/>
            <text x="135" y="316" text-anchor="middle" fill="#7dd3fc" font-family="monospace" font-size="11">kql ${ctx.kqlRules.length.toLocaleString()} (${newKqlCount} new)</text>
          </g>

          <!-- 04 RESPOND -->
          <g class="node-glow" style="cursor:pointer" id="nodeRespond">
            <ellipse cx="325" cy="312" rx="52" ry="20" stroke="#38bdf8" stroke-opacity="0.35" transform="rotate(-10 325 312)"/>
            <circle cx="325" cy="312" r="24" fill="url(#gBlue)"/>
            <circle cx="325" cy="312" r="12" stroke="#e0f2fe" stroke-width="1.2" fill="rgba(56,189,248,0.25)"/>
            <text x="325" y="346" text-anchor="middle" fill="#94a3b8" font-family="monospace" font-size="10" letter-spacing="2">04 ACTORS • ${actors.length}</text>
          </g>
        </svg>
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
        </div>
      </section>
    </div>
  `;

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
                <span class="tag">${ips.length} IPs</span>
                <span class="tag">${doms.length} Domains</span>
                <span class="tag">${a.shodanQueries.length} Shodan</span>
                ${a.kqlCount > 0 ? `<span class="tag tag-new">${a.kqlCount} KQL Rules</span>` : ""}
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

function exportSentinelArm(rule: KqlDetection) {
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
          queryFrequency: "PT1H",
          queryPeriod: "PT24H",
          triggerOperator: "GreaterThan",
          triggerThreshold: 0,
          tactics: [rule.mitre_tactic.split(" / ")[0]],
          techniques: [rule.mitre_technique.split(" / ")[0]],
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
              ? `<div class="inc-tags">${cves.map((c) => `<a class="tag" style="color:#fca5a5;border-color:rgba(239,68,68,0.4);text-decoration:none;" href="https://nvd.nist.gov/vuln/detail/${esc(c.cve)}" target="_blank" rel="noopener">${esc(c.cve)}</a>`).join("")}</div>`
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
                <div style="display:flex;gap:6px;">
                  <button class="btn-sm copy-kql-btn" data-id="${esc(rule.id)}">Copy KQL</button>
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
        <button class="tab-btn ${ctx.activeTab === "kql" ? "active" : ""}" id="tabKql">Sentinel KQL (${ctx.kqlRules.length})${newKqlCount ? ` • ${newKqlCount} NEW` : ""}</button>
        <button class="tab-btn ${ctx.activeTab === "ioc" ? "active" : ""}" id="tabIoc">Full IOC List &amp; Shodan (${ctx.iocStream.iocs.length})</button>
        <button class="tab-btn ${ctx.activeTab === "actors" ? "active" : ""}" id="tabActors">Threat Actors &amp; Infra (${actorCount})</button>
        <button class="tab-btn ${ctx.activeTab === "map" ? "active" : ""}" id="tabMap">APAC Map (${ctx.payload.incidents.length})</button>
      </div>
    </header>
    <div id="mainContent"></div>
  `;

  document.getElementById("brandHome")?.addEventListener("click", () => { ctx.activeTab = "home"; renderShell(); });
  document.getElementById("tabHome")?.addEventListener("click", () => { ctx.activeTab = "home"; renderShell(); });
  document.getElementById("tabKql")?.addEventListener("click", () => { ctx.activeTab = "kql"; renderShell(); });
  document.getElementById("tabIoc")?.addEventListener("click", () => { ctx.activeTab = "ioc"; renderShell(); });
  document.getElementById("tabActors")?.addEventListener("click", () => { ctx.activeTab = "actors"; renderShell(); });
  document.getElementById("tabMap")?.addEventListener("click", () => { ctx.activeTab = "map"; renderShell(); });

  if (ctx.activeTab === "home") renderHomeView();
  else if (ctx.activeTab === "kql") renderKqlView();
  else if (ctx.activeTab === "ioc") renderIocView();
  else if (ctx.activeTab === "actors") renderActorsView();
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
  const [payload, kqlStream, iocStream] = await Promise.all([
    hydrateBootstrap(),
    hydrateKqlStream(),
    hydrateIocStream(),
  ]);
  ctx.payload = payload;
  ctx.kqlRules = kqlStream.detections;
  ctx.mergedByTable = kqlStream.merged_by_table;
  ctx.iocStream = iocStream;
  renderShell();
}

init();
