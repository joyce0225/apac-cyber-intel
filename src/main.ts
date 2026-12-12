import "maplibre-gl/dist/maplibre-gl.css";
import "./styles.css";
import maplibregl from "maplibre-gl";
import { APAC_COORDS, type BootstrapPayload, type Incident } from "./types.js";
import { SAMPLE_BOOTSTRAP } from "./data/sample-incidents.js";
import { SENTINEL_KQL_DETECTIONS, type KqlDetection } from "./data/kql-detections.js";

const ctx: {
  payload: BootstrapPayload;
  kqlRules: KqlDetection[];
  activeTab: "map" | "kql";
  activeRegion: string;
  activeKqlCategory: string;
  activeKqlTable: string;
  map: maplibregl.Map | null;
  markers: maplibregl.Marker[];
} = {
  payload: SAMPLE_BOOTSTRAP,
  kqlRules: SENTINEL_KQL_DETECTIONS,
  activeTab: "map",
  activeRegion: "ALL",
  activeKqlCategory: "ALL",
  activeKqlTable: "ALL",
  map: null,
  markers: [],
};

const analysisWorker = new Worker(new URL("./workers/analysis.worker.ts", import.meta.url), {
  type: "module",
});

async function hydrateBootstrap(): Promise<BootstrapPayload> {
  for (const endpoint of ["/api/bootstrap", "./bootstrap.json"]) {
    try {
      const res = await fetch(endpoint);
      if (res.ok) {
        const data = (await res.json()) as BootstrapPayload;
        if (Array.isArray(data?.incidents) && data.incidents.length > 0) return data;
      }
    } catch {
      // Try next source
    }
  }
  return SAMPLE_BOOTSTRAP;
}

async function hydrateKqlStream(): Promise<KqlDetection[]> {
  for (const endpoint of ["./kql-stream.json", "/api/kql"]) {
    try {
      const res = await fetch(endpoint);
      if (res.ok) {
        const data = (await res.json()) as { detections?: KqlDetection[] };
        if (Array.isArray(data?.detections) && data.detections.length > 0) return data.detections;
      }
    } catch {
      // Try next source
    }
  }
  return SENTINEL_KQL_DETECTIONS;
}

function getFiltered(): Incident[] {
  return ctx.payload.incidents.filter(
    (i) => ctx.activeRegion === "ALL" || i.country_region === ctx.activeRegion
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
          `<strong>${inc.victim}</strong><br/>${inc.country_region} • ${inc.attack_type}<br/><small>${inc.reported_date}</small>`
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
  const allCategories = ["ALL", ...Array.from(new Set(ctx.kqlRules.map((r) => r.category || "General"))).sort()];
  const allTables = ["ALL", ...Array.from(new Set(ctx.kqlRules.flatMap((r) => r.tables))).sort()];
  const filteredRules = ctx.kqlRules.filter(
    (r) =>
      (ctx.activeKqlTable === "ALL" || r.tables.includes(ctx.activeKqlTable)) &&
      (ctx.activeKqlCategory === "ALL" || (r.category || "General") === ctx.activeKqlCategory)
  );

  root.innerHTML = `
    <div class="kql-wrap">
      <div class="stream-banner">
        <div>
          <strong>Microsoft Sentinel KQL-Only Stream (APAC + Elastic Security Labs Blog &amp; Threat Command):</strong>
          <code>${streamUrl}</code>
        </div>
        <div style="display:flex;gap:8px;">
          <button class="btn-sm" id="copyStreamBtn">Copy Stream URL</button>
          <a class="btn-sm" href="./kql-stream.json" target="_blank" style="text-decoration:none;">Open Raw JSON</a>
        </div>
      </div>

      <section class="panel">
        <h2>Actionable Sentinel KQL Rules (${filteredRules.length}) — Filter by Track &amp; Sentinel Table</h2>
        <div class="pill-row" id="kqlCategoryPills">
          ${allCategories
            .map(
              (c) =>
                `<button class="pill ${ctx.activeKqlCategory === c ? "active" : ""}" data-cat="${c}">${
                  c === "ALL" ? "All Tracks" : c
                }</button>`
            )
            .join("")}
        </div>
        <div class="pill-row" id="kqlTablePills">
          ${allTables
            .map(
              (t) =>
                `<button class="pill ${ctx.activeKqlTable === t ? "active" : ""}" data-table="${t}">${
                  t === "ALL" ? "All Sentinel Tables" : t
                }</button>`
            )
            .join("")}
        </div>
        <div id="kqlList">
          ${filteredRules
            .map((rule) => {
              const matched = ctx.payload.incidents.filter((i) => i.attack_type === rule.attack_type);
              const srcLink = rule.source_url
                ? `<a class="art-link" href="${rule.source_url}" target="_blank" rel="noopener">Source: ${rule.source_name || rule.source_url}</a>`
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
                              <span class="tag">${inc.country_region}</span>
                              <span class="linked-date">${inc.reported_date}</span>
                              <a href="${primaryUrl}" target="_blank" rel="noopener">${inc.victim}</a>
                              <span class="linked-src">— ${source}</span>
                            </div>`;
                          })
                          .join("")}
                      </div>
                    </details>`
                  : `<span class="tag">Linked APAC Incidents: 0</span>`;
              return `
              <div class="inc-card">
                <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:10px;flex-wrap:wrap;">
                  <div class="inc-title">${rule.id}: ${rule.title}</div>
                  <div style="display:flex;gap:6px;">
                    <button class="btn-sm copy-kql-btn" data-id="${rule.id}">Copy KQL</button>
                    <button class="btn-sm arm-kql-btn" data-id="${rule.id}">Export Sentinel ARM JSON</button>
                  </div>
                </div>
                <div class="inc-tags">
                  <span class="tag">${rule.category || "General"}</span>
                  <span class="tag">${rule.attack_type}</span>
                  <span class="tag">${rule.severity}</span>
                  <span class="tag">MITRE: ${rule.mitre_technique}</span>
                  <span class="tag">Tables: ${rule.tables.join(", ")}</span>
                </div>
                <div class="inc-summary">${rule.description}</div>
                ${srcLink}
                ${linkedHtml}
                <pre class="kql-code">${rule.kql.replace(/</g, "&lt;").replace(/>/g, "&gt;")}</pre>
              </div>`;
            })
            .join("")}
        </div>
      </section>
    </div>
  `;

  document.getElementById("copyStreamBtn")?.addEventListener("click", (e) => {
    navigator.clipboard.writeText(streamUrl);
    (e.target as HTMLButtonElement).textContent = "Copied!";
    setTimeout(() => ((e.target as HTMLButtonElement).textContent = "Copy Stream URL"), 1500);
  });

  document.querySelectorAll("#kqlCategoryPills button").forEach((btn) => {
    btn.addEventListener("click", () => {
      ctx.activeKqlCategory = btn.getAttribute("data-cat") || "ALL";
      renderKqlView();
    });
  });

  document.querySelectorAll("#kqlTablePills button").forEach((btn) => {
    btn.addEventListener("click", () => {
      ctx.activeKqlTable = btn.getAttribute("data-table") || "ALL";
      renderKqlView();
    });
  });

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

  document.querySelectorAll(".arm-kql-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const rule = ctx.kqlRules.find((r) => r.id === btn.getAttribute("data-id"));
      if (rule) exportSentinelArm(rule);
    });
  });
}

function renderPanels() {
  const filtered = getFiltered();
  renderMapMarkers(filtered);
  analysisWorker.postMessage({ incidents: filtered });

  const regions = ["ALL", ...Array.from(new Set(ctx.payload.incidents.map((i) => i.country_region))).sort()];
  const pillsEl = document.getElementById("regionPills");
  if (pillsEl) {
    pillsEl.innerHTML = regions
      .map(
        (r) =>
          `<button class="pill ${ctx.activeRegion === r ? "active" : ""}" data-region="${r}">${
            r === "ALL" ? "All APAC" : r
          }</button>`
      )
      .join("");
    pillsEl.querySelectorAll("button").forEach((btn) => {
      btn.addEventListener("click", () => {
        ctx.activeRegion = btn.getAttribute("data-region") || "ALL";
        renderPanels();
      });
    });
  }

  const listEl = document.getElementById("incidentFeed");
  if (listEl) {
    listEl.innerHTML = filtered
      .map(
        (inc) => `
      <div class="inc-card">
        <div class="inc-title">${inc.victim}</div>
        <div class="inc-tags">
          <span class="tag">${inc.country_region}</span>
          <span class="tag">${inc.attack_type}</span>
          <span class="tag">${inc.severity}</span>
          <span class="tag">${inc.reported_date}</span>
        </div>
        <div class="inc-summary">${inc.summary}</div>
        ${inc.articles
          .map(
            (a) =>
              `<a class="art-link" href="${a.url}" target="_blank" rel="noopener">[${a.language}] ${a.title} — ${a.source}</a>`
          )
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
        <h2>Confirmed Incidents &amp; Multilingual Articles</h2>
        <div class="pill-row" id="regionPills"></div>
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
        <div>${k}</div>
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
        <p>Source: ${ctx.payload.meta.source} • Updated: ${ctx.payload.meta.generated_at}</p>
      </div>
      <div class="nav-tabs">
        <button class="tab-btn ${ctx.activeTab === "map" ? "active" : ""}" id="tabMap">APAC Threat Map &amp; Feed</button>
        <button class="tab-btn ${ctx.activeTab === "kql" ? "active" : ""}" id="tabKql">Sentinel KQL Detections (${ctx.kqlRules.length})</button>
      </div>
    </header>
    <div id="mainContent"></div>
  `;

  document.getElementById("tabMap")?.addEventListener("click", () => {
    ctx.activeTab = "map";
    renderShell();
  });
  document.getElementById("tabKql")?.addEventListener("click", () => {
    ctx.activeTab = "kql";
    renderShell();
  });

  if (ctx.activeTab === "kql") {
    renderKqlView();
  } else {
    renderMapView();
  }
}

async function init() {
  const [payload, kqlRules] = await Promise.all([hydrateBootstrap(), hydrateKqlStream()]);
  ctx.payload = payload;
  ctx.kqlRules = kqlRules;
  renderShell();
}

init();
