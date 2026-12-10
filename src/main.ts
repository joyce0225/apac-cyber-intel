import "maplibre-gl/dist/maplibre-gl.css";
import "./styles.css";
import maplibregl from "maplibre-gl";
import { APAC_COORDS, type BootstrapPayload, type Incident } from "./types.js";
import { SAMPLE_BOOTSTRAP } from "./data/sample-incidents.js";

// Central AppContext (modeled after worldmonitor's AppContext)
const ctx: {
  payload: BootstrapPayload;
  activeRegion: string;
  map: maplibregl.Map | null;
  markers: maplibregl.Marker[];
} = {
  payload: SAMPLE_BOOTSTRAP,
  activeRegion: "ALL",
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

async function init() {
  const app = document.getElementById("app")!;
  ctx.payload = await hydrateBootstrap();

  app.innerHTML = `
    <header>
      <div>
        <h1>APAC Cyber Intel</h1>
        <p>Source: ${ctx.payload.meta.source} • Model: ${ctx.payload.meta.llm_model} • Updated: ${ctx.payload.meta.generated_at}</p>
      </div>
    </header>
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

init();
