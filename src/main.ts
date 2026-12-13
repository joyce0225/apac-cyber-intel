import "maplibre-gl/dist/maplibre-gl.css";
import "./styles.css";
import maplibregl from "maplibre-gl";
import { APAC_COORDS, type BootstrapPayload, type Incident } from "./types.js";
import { SAMPLE_BOOTSTRAP } from "./data/sample-incidents.js";
import { SENTINEL_KQL_DETECTIONS, type KqlDetection } from "./data/kql-detections.js";
import { FALLBACK_IOC_STREAM, type IocStreamPayload } from "./data/ioc-patterns.js";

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
  activeTab: "map" | "kql" | "ioc";
  kqlViewMode: "rules" | "tables";
  iocSubTab: "iocs" | "shodan" | "patterns" | "skills";
  activeRegion: string;
  activeIncidentSurface: string;
  kqlSearch: string;
  activeKqlPlatform: string;
  activeKqlSurface: string;
  activeKqlFamily: string;
  activeKqlTable: string;
  kqlPage: number;
  iocSearch: string;
  activeIocType: string;
  activeIocSurface: string;
  iocPage: number;
  map: maplibregl.Map | null;
  markers: maplibregl.Marker[];
} = {
  payload: SAMPLE_BOOTSTRAP,
  kqlRules: SENTINEL_KQL_DETECTIONS,
  mergedByTable: [],
  iocStream: FALLBACK_IOC_STREAM,
  activeTab: "map",
  kqlViewMode: "rules",
  iocSubTab: "iocs",
  activeRegion: "ALL",
  activeIncidentSurface: "ALL",
  kqlSearch: "",
  activeKqlPlatform: "ALL",
  activeKqlSurface: "ALL",
  activeKqlFamily: "ALL",
  activeKqlTable: "ALL",
  kqlPage: 1,
  iocSearch: "",
  activeIocType: "ALL",
  activeIocSurface: "ALL",
  iocPage: 1,
  map: null,
  markers: [],
};

const analysisWorker = new Worker(new URL("./workers/analysis.worker.ts", import.meta.url), {
  type: "module",
});

function esc(s: string): string {
  return String(s || "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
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
      .setPopup(
        new maplibregl.Popup({ offset: 18 }).setHTML(
          `<strong>${esc(inc.victim)}</strong><br/>${esc(inc.country_region)} • ${esc(inc.attack_type)}<br/><small>${esc(inc.attack_surface || "")} • ${esc(inc.mitre_technique || "")}</small>`
        )
      )
      .addTo(ctx.map);
    ctx.markers.push(marker);
  }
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
  const blob = new Blob([JSON.stringify(arm, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `${rule.id.toLowerCase()}-sentinel-arm.json`;
  a.click();
  URL.revokeObjectURL(url);
}

function renderKqlView() {
  const root = document.getElementById("mainContent")!;
  const streamUrl = new URL("./kql-stream.json", window.location.href).href;

  const allPlatforms = ["ALL", ...Array.from(new Set(ctx.kqlRules.map((r) => r.platform || "Microsoft Sentinel"))).sort()];
  const allSurfaces = ["ALL", ...Array.from(new Set(ctx.kqlRules.map((r) => r.attack_surface || "Endpoint / Kernel"))).sort()];
  const allFamilies = ["ALL", ...Array.from(new Set(ctx.kqlRules.map((r) => r.family || "general"))).sort()];
  const allTables = ["ALL", ...Array.from(new Set(ctx.kqlRules.flatMap((r) => r.tables))).sort()];

  const q = ctx.kqlSearch.trim().toLowerCase();
  const filteredRules = ctx.kqlRules.filter((r) => {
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
              kql: rules.slice(0, 25).map((r) => `// === [${r.id}] ${r.title} (${r.mitre_technique}) ===\n${r.kql}`).join("\n\n// ------------------------------------------------------------\n\n"),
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
              <span class="tag">Linked CISA KEV / CVEs: ${tb.linked_cve_count}</span>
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

            const cveHtml =
              cves.length > 0
                ? `<div class="inc-tags" style="margin-top:8px;">
                    ${cves
                      .map(
                        (c) =>
                          `<a class="tag" style="color:#fca5a5;border-color:rgba(239,68,68,0.4);text-decoration:none;" href="https://nvd.nist.gov/vuln/detail/${esc(c.cve)}" target="_blank" rel="noopener" title="${esc(c.vendor_product)}: ${esc(c.name)}">${esc(c.cve)} (${esc(c.source)})</a>`
                      )
                      .join("")}
                  </div>`
                : "";

            const linkedHtml =
              matched.length > 0
                ? `<details class="linked-box">
                    <summary>Linked APAC Incidents (${matched.length}) — click to inspect</summary>
                    <div class="linked-list">
                      ${matched
                        .map((inc) => {
                          const primaryUrl = inc.articles?.[0]?.url || "#";
                          const source = inc.articles?.[0]?.source || inc.sector;
                          return `<div class="linked-item">
                            <span class="tag">${esc(inc.country_region)}</span>
                            <span class="linked-date">${esc(inc.reported_date)}</span>
                            <a href="${esc(primaryUrl)}" target="_blank" rel="noopener">${esc(inc.victim)}</a>
                            <span class="linked-src">— ${esc(source)}</span>
                          </div>`;
                        })
                        .join("")}
                    </div>
                  </details>`
                : "";

            const researchHtml =
              research.length > 0
                ? `<details class="linked-box">
                    <summary>Merged Security Research (${research.length} vendor reports) — click to inspect</summary>
                    <div class="linked-list">
                      ${research
                        .map(
                          (rs) => `<div class="linked-item">
                            <span class="tag">${esc(rs.vendor)}</span>
                            <span class="linked-date">${esc(rs.published_at)}</span>
                            <a href="${esc(rs.url)}" target="_blank" rel="noopener">${esc(rs.title)}</a>
                          </div>`
                        )
                        .join("")}
                    </div>
                  </details>`
                : "";

            return `
            <div class="inc-card">
              <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:10px;flex-wrap:wrap;">
                <div class="inc-title">${esc(rule.id)}: ${esc(rule.title)}</div>
                <div style="display:flex;gap:6px;">
                  <button class="btn-sm copy-kql-btn" data-id="${esc(rule.id)}">Copy KQL</button>
                  <button class="btn-sm arm-kql-btn" data-id="${esc(rule.id)}">Export ARM JSON</button>
                </div>
              </div>
              <div class="inc-tags">
                ${rule.attack_surface ? `<span class="tag tag-surface">Surface: ${esc(rule.attack_surface)}</span>` : ""}
                <span class="tag tag-mitre">MITRE: ${esc(rule.mitre_technique)}</span>
                ${rule.family ? `<span class="tag tag-family">Family: ${esc(rule.family)}</span>` : ""}
                ${rule.platform ? `<span class="tag">${esc(rule.platform)}</span>` : ""}
                <span class="tag">${esc(rule.severity)}</span>
                <span class="tag">Tables: ${esc(rule.tables.join(", "))}</span>
              </div>
              <div class="inc-summary">${esc(rule.description)}</div>
              ${rule.vuln_rationale ? `<div class="inc-summary" style="color:#93c5fd;"><strong>IR &amp; Vulnerability Context:</strong> ${esc(rule.vuln_rationale)}</div>` : ""}
              ${rule.source_url ? `<a class="art-link" href="${esc(rule.source_url)}" target="_blank" rel="noopener">Source: ${esc(rule.source_name || rule.source_url)}</a>` : ""}
              ${cveHtml}
              ${linkedHtml}
              ${researchHtml}
              <pre class="kql-code">${esc(rule.kql)}</pre>
            </div>`;
          })
          .join("");

  root.innerHTML = `
    <div class="kql-wrap">
      <div class="stream-banner">
        <div>
          <strong>Microsoft Sentinel KQL-Only Stream (${ctx.kqlRules.length} unique rules — Offensive AI Intel + APAC + CISA KEV):</strong>
          <code>${esc(streamUrl)}</code>
        </div>
        <div style="display:flex;gap:8px;flex-wrap:wrap;">
          <button class="btn-sm" id="copyStreamBtn">Copy Stream URL</button>
          <a class="btn-sm" href="./kql-stream.json" target="_blank" style="text-decoration:none;">Open Raw JSON</a>
        </div>
      </div>

      <section class="panel">
        <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;margin-bottom:12px;">
          <h2 style="margin:0;">Sentinel KQL Detections (${filteredRules.length} matching / ${ctx.kqlRules.length} total)</h2>
          <div class="nav-tabs">
            <button class="pill ${ctx.kqlViewMode === "rules" ? "active" : ""}" id="modeRules">Deduplicated Rules (${filteredRules.length})</button>
            <button class="pill ${ctx.kqlViewMode === "tables" ? "active" : ""}" id="modeTables">Merged by Table (${tableBundles.length})</button>
          </div>
        </div>
        ${
          ctx.kqlViewMode === "rules"
            ? `<div class="filter-bar">
                <input class="search-box" id="kqlSearchInput" value="${esc(ctx.kqlSearch)}" placeholder="Search 1,066+ KQL rules by title, family (artex, ares, neurosploit...), MITRE, CVE, or KQL..." />
                <select class="filter-select" id="kqlPlatformSel">
                  ${allPlatforms.map((p) => `<option value="${esc(p)}" ${ctx.activeKqlPlatform === p ? "selected" : ""}>${p === "ALL" ? "All Platforms" : esc(p)}</option>`).join("")}
                </select>
                <select class="filter-select" id="kqlSurfaceSel">
                  ${allSurfaces.map((s) => `<option value="${esc(s)}" ${ctx.activeKqlSurface === s ? "selected" : ""}>${s === "ALL" ? "All Attack Surfaces" : esc(s)}</option>`).join("")}
                </select>
                <select class="filter-select" id="kqlFamilySel">
                  ${allFamilies.map((f) => `<option value="${esc(f)}" ${ctx.activeKqlFamily === f ? "selected" : ""}>${f === "ALL" ? `All Families (${allFamilies.length - 1})` : esc(f)}</option>`).join("")}
                </select>
                <select class="filter-select" id="kqlTableSel">
                  ${allTables.map((t) => `<option value="${esc(t)}" ${ctx.activeKqlTable === t ? "selected" : ""}>${t === "ALL" ? `All Tables (${allTables.length - 1})` : esc(t)}</option>`).join("")}
                </select>
              </div>
              <div class="pager">
                <span>Showing ${(ctx.kqlPage - 1) * PAGE_SIZE + 1}–${Math.min(ctx.kqlPage * PAGE_SIZE, filteredRules.length)} of ${filteredRules.length} KQL rules</span>
                <div style="display:flex;gap:6px;">
                  <button class="btn-sm" id="kqlPrev" ${ctx.kqlPage <= 1 ? "disabled" : ""}>← Prev</button>
                  <span style="padding:4px 8px;">Page ${ctx.kqlPage} / ${totalPages}</span>
                  <button class="btn-sm" id="kqlNext" ${ctx.kqlPage >= totalPages ? "disabled" : ""}>Next →</button>
                </div>
              </div>`
            : ""
        }
        <div id="kqlList">${bodyHtml || `<div class="inc-card">No KQL rules match your filters.</div>`}</div>
      </section>
    </div>
  `;

  document.getElementById("modeRules")?.addEventListener("click", () => { ctx.kqlViewMode = "rules"; renderKqlView(); });
  document.getElementById("modeTables")?.addEventListener("click", () => { ctx.kqlViewMode = "tables"; renderKqlView(); });
  document.getElementById("copyStreamBtn")?.addEventListener("click", (e) => {
    navigator.clipboard.writeText(streamUrl);
    (e.target as HTMLButtonElement).textContent = "Copied!";
    setTimeout(() => ((e.target as HTMLButtonElement).textContent = "Copy Stream URL"), 1500);
  });

  document.getElementById("kqlSearchInput")?.addEventListener("change", (e) => {
    ctx.kqlSearch = (e.target as HTMLInputElement).value;
    ctx.kqlPage = 1;
    renderKqlView();
  });
  document.getElementById("kqlPlatformSel")?.addEventListener("change", (e) => {
    ctx.activeKqlPlatform = (e.target as HTMLSelectElement).value;
    ctx.kqlPage = 1;
    renderKqlView();
  });
  document.getElementById("kqlSurfaceSel")?.addEventListener("change", (e) => {
    ctx.activeKqlSurface = (e.target as HTMLSelectElement).value;
    ctx.kqlPage = 1;
    renderKqlView();
  });
  document.getElementById("kqlFamilySel")?.addEventListener("change", (e) => {
    ctx.activeKqlFamily = (e.target as HTMLSelectElement).value;
    ctx.kqlPage = 1;
    renderKqlView();
  });
  document.getElementById("kqlTableSel")?.addEventListener("change", (e) => {
    ctx.activeKqlTable = (e.target as HTMLSelectElement).value;
    ctx.kqlPage = 1;
    renderKqlView();
  });
  document.getElementById("kqlPrev")?.addEventListener("click", () => { if (ctx.kqlPage > 1) { ctx.kqlPage--; renderKqlView(); } });
  document.getElementById("kqlNext")?.addEventListener("click", () => { if (ctx.kqlPage < totalPages) { ctx.kqlPage++; renderKqlView(); } });

  document.querySelectorAll(".copy-kql-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const rule = ctx.kqlRules.find((r) => r.id === btn.getAttribute("data-id"));
      if (rule) {
        navigator.clipboard.writeText(rule.kql);
        btn.textContent = "Copied!";
        setTimeout(() => (btn.textContent = "Copy KQL"), 1500);
      }
    });
  });
  document.querySelectorAll(".copy-table-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const tb = tableBundles.find((b) => b.table === btn.getAttribute("data-table"));
      if (tb) {
        navigator.clipboard.writeText(tb.kql);
        btn.textContent = "Copied!";
        setTimeout(() => (btn.textContent = "Copy Merged Table KQL"), 1500);
      }
    });
  });
  document.querySelectorAll(".arm-kql-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const rule = ctx.kqlRules.find((r) => r.id === btn.getAttribute("data-id"));
      if (rule) exportSentinelArm(rule);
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
    ...Array.from(
      new Set([
        ...stream.iocs.map((i) => i.attack_surface),
        ...stream.shodan_hunts.map((s) => s.attack_surface),
        ...stream.attack_patterns.map((p) => p.attack_surface),
      ])
    ).sort(),
  ];
  const allIocTypes = ["ALL", ...Array.from(new Set(stream.iocs.map((i) => i.type))).sort()];

  let contentHtml = "";

  if (ctx.iocSubTab === "iocs") {
    const filtered = stream.iocs.filter((i) => {
      if (ctx.activeIocType !== "ALL" && i.type !== ctx.activeIocType) return false;
      if (ctx.activeIocSurface !== "ALL" && i.attack_surface !== ctx.activeIocSurface) return false;
      if (q) {
        const hay = `${i.value} ${i.type} ${i.threat_family} ${i.attack_surface} ${i.mitre_techniques.join(" ")} ${i.notes}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
    const totalPages = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE));
    if (ctx.iocPage > totalPages) ctx.iocPage = 1;
    const pageItems = filtered.slice((ctx.iocPage - 1) * PAGE_SIZE, ctx.iocPage * PAGE_SIZE);

    contentHtml = `
      <div class="pager">
        <span>Showing ${(ctx.iocPage - 1) * PAGE_SIZE + 1}–${Math.min(ctx.iocPage * PAGE_SIZE, filtered.length)} of ${filtered.length} extracted IOCs</span>
        <div style="display:flex;gap:6px;">
          <button class="btn-sm" id="iocPrev" ${ctx.iocPage <= 1 ? "disabled" : ""}>← Prev</button>
          <span style="padding:4px 8px;">Page ${ctx.iocPage} / ${totalPages}</span>
          <button class="btn-sm" id="iocNext" ${ctx.iocPage >= totalPages ? "disabled" : ""}>Next →</button>
        </div>
      </div>
      ${pageItems
        .map(
          (ioc) => `
        <div class="inc-card">
          <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:10px;flex-wrap:wrap;">
            <div class="inc-title"><code>${esc(ioc.value)}</code></div>
            <button class="btn-sm copy-ioc-kql" data-id="${esc(ioc.id)}">Copy Sentinel KQL Pivot</button>
          </div>
          <div class="inc-tags">
            <span class="tag">${esc(ioc.type.toUpperCase())}</span>
            <span class="tag tag-family">${esc(ioc.threat_family)}</span>
            <span class="tag tag-surface">Surface: ${esc(ioc.attack_surface)}</span>
            <span class="tag tag-mitre">MITRE: ${esc(ioc.mitre_techniques.join(", "))}</span>
            <span class="tag">${esc(ioc.confidence)} • ${esc(ioc.first_seen)}</span>
          </div>
          <div class="inc-summary">${esc(ioc.notes)}</div>
          <a class="art-link" href="${esc(ioc.source_url)}" target="_blank" rel="noopener">Source: ${esc(ioc.source)}</a>
          <pre class="kql-code">${esc(ioc.sentinel_kql)}</pre>
        </div>`
        )
        .join("")}`;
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
          <span class="tag tag-family">Family: ${esc(sh.family)}</span>
          <span class="tag tag-surface">Surface: ${esc(sh.attack_surface)}</span>
          <span class="tag tag-mitre">MITRE: ${esc(sh.mitre_techniques.join(", "))}</span>
          <span class="tag">${esc(sh.scope)}</span>
        </div>
        <div class="inc-summary">${esc(sh.notes)}</div>
        <pre class="kql-code">// ${esc(sh.platform)} Exposure Query\n${esc(sh.query)}\n\n// Microsoft Sentinel Companion Hunt\n${esc(sh.sentinel_kql)}</pre>
      </div>`
      )
      .join("");
  } else if (ctx.iocSubTab === "patterns") {
    const filtered = stream.attack_patterns.filter((p) => {
      if (ctx.activeIocSurface !== "ALL" && p.attack_surface !== ctx.activeIocSurface) return false;
      if (q) {
        const hay = `${p.name} ${p.threat_family} ${p.attack_surface} ${p.mitre_techniques.join(" ")} ${p.description}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
    contentHtml = filtered
      .map(
        (pat) => `
      <div class="inc-card">
        <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:10px;flex-wrap:wrap;">
          <div class="inc-title">${esc(pat.id)}: ${esc(pat.name)}</div>
          <button class="btn-sm copy-pat-kql" data-id="${esc(pat.id)}">Copy Sentinel KQL</button>
        </div>
        <div class="inc-tags">
          <span class="tag tag-surface">Surface: ${esc(pat.attack_surface)}</span>
          <span class="tag tag-mitre">Tactics: ${esc(pat.mitre_tactics.join(" → "))}</span>
          <span class="tag tag-mitre">MITRE: ${esc(pat.mitre_techniques.join(", "))}</span>
          <span class="tag">${esc(pat.severity)}</span>
          <span class="tag">Tables: ${esc(pat.sentinel_tables.join(", "))}</span>
        </div>
        <div class="ttp-chain">
          ${pat.ttp_chain.map((step) => `<span class="ttp-step">${esc(step)}</span>`).join(" <span>→</span> ")}
        </div>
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
        <div class="inc-tags">
          <span class="tag tag-surface">Category: ${esc(sk.category)}</span>
          <span class="tag">Forefy Defend Skill</span>
        </div>
        <div class="inc-summary">${esc(sk.description)}</div>
        <a class="art-link" href="${esc(sk.reference)}" target="_blank" rel="noopener">${esc(sk.reference)}</a>
      </div>`
      )
      .join("");
  }

  root.innerHTML = `
    <div class="kql-wrap">
      <div class="stream-banner">
        <div>
          <strong>IOCs, Shodan &amp; Attack Patterns Stream (${stream.iocs.length} IOCs • ${stream.shodan_hunts.length} Shodan/Infra Hunts • ${stream.attack_patterns.length} MITRE Patterns):</strong>
          <code>${esc(iocStreamUrl)}</code>
        </div>
        <div style="display:flex;gap:8px;flex-wrap:wrap;">
          <button class="btn-sm" id="copyIocStreamBtn">Copy IOC Stream URL</button>
          <a class="btn-sm" href="./ioc-stream.json" target="_blank" style="text-decoration:none;">Open Raw JSON</a>
        </div>
      </div>

      <section class="panel">
        <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;margin-bottom:12px;">
          <h2 style="margin:0;">Infused Defend / Parse-* / Shodan Intelligence</h2>
          <div class="nav-tabs">
            <button class="pill ${ctx.iocSubTab === "iocs" ? "active" : ""}" id="subIocs">IOCs &amp; KQL Pivots (${stream.iocs.length})</button>
            <button class="pill ${ctx.iocSubTab === "shodan" ? "active" : ""}" id="subShodan">Shodan / Infra Hunts (${stream.shodan_hunts.length})</button>
            <button class="pill ${ctx.iocSubTab === "patterns" ? "active" : ""}" id="subPatterns">Attack Patterns &amp; MITRE (${stream.attack_patterns.length})</button>
            <button class="pill ${ctx.iocSubTab === "skills" ? "active" : ""}" id="subSkills">Forefy Parse-* Skills (${stream.parse_skills.length})</button>
          </div>
        </div>
        ${
          ctx.iocSubTab !== "skills"
            ? `<div class="filter-bar">
                <input class="search-box" id="iocSearchInput" value="${esc(ctx.iocSearch)}" placeholder="Search IP, domain, CVE, Shodan query, family (artex, ollama, mcp, ivanti...), or MITRE ID..." />
                <select class="filter-select" id="iocSurfaceSel">
                  ${allSurfaces.map((s) => `<option value="${esc(s)}" ${ctx.activeIocSurface === s ? "selected" : ""}>${s === "ALL" ? "All Attack Surfaces" : esc(s)}</option>`).join("")}
                </select>
                ${
                  ctx.iocSubTab === "iocs"
                    ? `<select class="filter-select" id="iocTypeSel">
                        ${allIocTypes.map((t) => `<option value="${esc(t)}" ${ctx.activeIocType === t ? "selected" : ""}>${t === "ALL" ? "All IOC Types" : esc(t.toUpperCase())}</option>`).join("")}
                      </select>`
                    : ""
                }
              </div>`
            : ""
        }
        <div>${contentHtml || `<div class="inc-card">No records match your filters.</div>`}</div>
      </section>
    </div>
  `;

  document.getElementById("subIocs")?.addEventListener("click", () => { ctx.iocSubTab = "iocs"; ctx.iocPage = 1; renderIocView(); });
  document.getElementById("subShodan")?.addEventListener("click", () => { ctx.iocSubTab = "shodan"; renderIocView(); });
  document.getElementById("subPatterns")?.addEventListener("click", () => { ctx.iocSubTab = "patterns"; renderIocView(); });
  document.getElementById("subSkills")?.addEventListener("click", () => { ctx.iocSubTab = "skills"; renderIocView(); });

  document.getElementById("copyIocStreamBtn")?.addEventListener("click", (e) => {
    navigator.clipboard.writeText(iocStreamUrl);
    (e.target as HTMLButtonElement).textContent = "Copied!";
    setTimeout(() => ((e.target as HTMLButtonElement).textContent = "Copy IOC Stream URL"), 1500);
  });
  document.getElementById("iocSearchInput")?.addEventListener("change", (e) => {
    ctx.iocSearch = (e.target as HTMLInputElement).value;
    ctx.iocPage = 1;
    renderIocView();
  });
  document.getElementById("iocSurfaceSel")?.addEventListener("change", (e) => {
    ctx.activeIocSurface = (e.target as HTMLSelectElement).value;
    ctx.iocPage = 1;
    renderIocView();
  });
  document.getElementById("iocTypeSel")?.addEventListener("change", (e) => {
    ctx.activeIocType = (e.target as HTMLSelectElement).value;
    ctx.iocPage = 1;
    renderIocView();
  });
  document.getElementById("iocPrev")?.addEventListener("click", () => { if (ctx.iocPage > 1) { ctx.iocPage--; renderIocView(); } });
  document.getElementById("iocNext")?.addEventListener("click", () => { ctx.iocPage++; renderIocView(); });

  document.querySelectorAll(".copy-ioc-kql").forEach((btn) => {
    btn.addEventListener("click", () => {
      const item = stream.iocs.find((i) => i.id === btn.getAttribute("data-id"));
      if (item) { navigator.clipboard.writeText(item.sentinel_kql); btn.textContent = "Copied!"; setTimeout(() => (btn.textContent = "Copy Sentinel KQL Pivot"), 1500); }
    });
  });
  document.querySelectorAll(".copy-shodan-q").forEach((btn) => {
    btn.addEventListener("click", () => {
      const item = stream.shodan_hunts.find((i) => i.id === btn.getAttribute("data-id"));
      if (item) { navigator.clipboard.writeText(item.query); btn.textContent = "Copied!"; setTimeout(() => (btn.textContent = `Copy ${item.platform} Query`), 1500); }
    });
  });
  document.querySelectorAll(".copy-shodan-kql").forEach((btn) => {
    btn.addEventListener("click", () => {
      const item = stream.shodan_hunts.find((i) => i.id === btn.getAttribute("data-id"));
      if (item) { navigator.clipboard.writeText(item.sentinel_kql); btn.textContent = "Copied!"; setTimeout(() => (btn.textContent = "Copy Sentinel KQL"), 1500); }
    });
  });
  document.querySelectorAll(".copy-pat-kql").forEach((btn) => {
    btn.addEventListener("click", () => {
      const item = stream.attack_patterns.find((i) => i.id === btn.getAttribute("data-id"));
      if (item) { navigator.clipboard.writeText(item.sentinel_kql); btn.textContent = "Copied!"; setTimeout(() => (btn.textContent = "Copy Sentinel KQL"), 1500); }
    });
  });
}

function renderPanels() {
  const filtered = getFilteredIncidents();
  renderMapMarkers(filtered);
  analysisWorker.postMessage({ incidents: filtered });

  const regions = ["ALL", ...Array.from(new Set(ctx.payload.incidents.map((i) => i.country_region))).sort()];
  const surfaces = ["ALL", ...Array.from(new Set(ctx.payload.incidents.map((i) => i.attack_surface || "Endpoint / Kernel"))).sort()];

  const pillsEl = document.getElementById("regionPills");
  if (pillsEl) {
    pillsEl.innerHTML = regions
      .map((r) => `<button class="pill ${ctx.activeRegion === r ? "active" : ""}" data-region="${esc(r)}">${r === "ALL" ? "All APAC" : esc(r)}</button>`)
      .join("");
    pillsEl.querySelectorAll("button").forEach((btn) => {
      btn.addEventListener("click", () => { ctx.activeRegion = btn.getAttribute("data-region") || "ALL"; renderPanels(); });
    });
  }

  const surfEl = document.getElementById("surfacePills");
  if (surfEl) {
    surfEl.innerHTML = surfaces
      .map((s) => `<button class="pill ${ctx.activeIncidentSurface === s ? "active" : ""}" data-surf="${esc(s)}">${s === "ALL" ? "All Attack Surfaces" : esc(s)}</button>`)
      .join("");
    surfEl.querySelectorAll("button").forEach((btn) => {
      btn.addEventListener("click", () => { ctx.activeIncidentSurface = btn.getAttribute("data-surf") || "ALL"; renderPanels(); });
    });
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
          ${inc.attack_surface ? `<span class="tag tag-surface">Surface: ${esc(inc.attack_surface)}</span>` : ""}
          ${inc.mitre_technique ? `<span class="tag tag-mitre">MITRE: ${esc(inc.mitre_technique)}</span>` : ""}
          <span class="tag">${esc(inc.severity)}</span>
          <span class="tag">${esc(inc.reported_date)}</span>
        </div>
        <div class="inc-summary">${esc(inc.summary)}</div>
        ${inc.articles
          .map((a) => `<a class="art-link" href="${esc(a.url)}" target="_blank" rel="noopener">[${esc(a.language)}] ${esc(a.title)} — ${esc(a.source)}</a>`)
          .join("")}
      </div>`
      )
      .join("");
  }
}

function renderMapView() {
  const root = document.getElementById("mainContent")!;
  root.innerHTML = `
    <div class="layout">
      <div style="display:flex;flex-direction:column;gap:16px;">
        <section class="panel">
          <h2>APAC Threat Map (MapLibre GL)</h2>
          <div id="map"></div>
        </section>
        <section class="panel">
          <h2>Observed Attack Types (Web Worker)</h2>
          <div id="attackBars"></div>
        </section>
      </div>
      <section class="panel">
        <h2>Confirmed Incidents • MITRE ATT&amp;CK &amp; Attack Surface</h2>
        <div class="pill-row" id="regionPills"></div>
        <div class="pill-row" id="surfacePills"></div>
        <div id="incidentFeed"></div>
      </section>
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
      .map(
        ([k, v]) => `
      <div class="bar-row">
        <div>${esc(k)}</div>
        <div class="bar-track"><div class="bar-fill" style="width:${Math.round((v / max) * 100)}%"></div></div>
        <div style="text-align:right;color:var(--muted)">${v}</div>
      </div>`
      )
      .join("");
  }
};

function renderShell() {
  const app = document.getElementById("app")!;
  app.innerHTML = `
    <header>
      <div>
        <h1>APAC Cyber Intel</h1>
        <p>Source: ${esc(ctx.payload.meta.source)} • Updated: ${esc(ctx.payload.meta.generated_at)}</p>
      </div>
      <div class="nav-tabs">
        <button class="tab-btn ${ctx.activeTab === "map" ? "active" : ""}" id="tabMap">APAC Threat Map (${ctx.payload.incidents.length})</button>
        <button class="tab-btn ${ctx.activeTab === "kql" ? "active" : ""}" id="tabKql">Sentinel KQL (${ctx.kqlRules.length})</button>
        <button class="tab-btn ${ctx.activeTab === "ioc" ? "active" : ""}" id="tabIoc">IOCs, Shodan &amp; Patterns (${ctx.iocStream.iocs.length + ctx.iocStream.shodan_hunts.length})</button>
      </div>
    </header>
    <div id="mainContent"></div>
  `;

  document.getElementById("tabMap")?.addEventListener("click", () => { ctx.activeTab = "map"; renderShell(); });
  document.getElementById("tabKql")?.addEventListener("click", () => { ctx.activeTab = "kql"; renderShell(); });
  document.getElementById("tabIoc")?.addEventListener("click", () => { ctx.activeTab = "ioc"; renderShell(); });

  if (ctx.activeTab === "kql") {
    renderKqlView();
  } else if (ctx.activeTab === "ioc") {
    renderIocView();
  } else {
    renderMapView();
  }
}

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
