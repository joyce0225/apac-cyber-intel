import type { Incident } from "../types.js";

// Client-side Web Worker (modeled after worldmonitor's analysis.worker.ts)
// Computes attack-type correlations, regional concentrations, and keyword search off the main thread.
self.onmessage = (event: MessageEvent<{ incidents: Incident[] }>) => {
  const { incidents } = event.data;
  const byRegion: Record<string, number> = {};
  const byAttack: Record<string, number> = {};
  const bySector: Record<string, number> = {};

  for (const inc of incidents) {
    byRegion[inc.country_region] = (byRegion[inc.country_region] || 0) + 1;
    byAttack[inc.attack_type] = (byAttack[inc.attack_type] || 0) + 1;
    bySector[inc.sector] = (bySector[inc.sector] || 0) + 1;
  }

  self.postMessage({ byRegion, byAttack, bySector });
};
