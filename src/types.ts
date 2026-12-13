export interface Article {
  title: string;
  source: string;
  language: string;
  url: string;
  published_at: string;
}

export interface Incident {
  id: string;
  victim: string;
  country_region: string;
  sector: string;
  attack_type: string;
  severity: "Critical" | "High" | "Medium" | "Low";
  confidence: number;
  reported_date: string;
  summary: string;
  attack_surface?: string;
  mitre_tactic?: string;
  mitre_technique?: string;
  coords?: [number, number]; // [lng, lat]
  articles: Article[];
}

export interface SeedMeta {
  generated_at: string;
  llm_model: string;
  embedding_model: string;
  raw_articles_ingested: number;
  candidate_clusters: number;
  confirmed_incidents: number;
  source: "upstash-redis" | "sample-fallback";
}

export interface BootstrapPayload {
  meta: SeedMeta;
  incidents: Incident[];
}

export const APAC_COORDS: Record<string, [number, number]> = {
  HK: [114.1694, 22.3193],
  SG: [103.8198, 1.3521],
  JP: [139.6917, 35.6895],
  KR: [126.978, 37.5665],
  TW: [121.5654, 25.033],
  AU: [151.2093, -33.8688],
  CN: [116.4074, 39.9042],
  APAC: [115.0, 15.0],
};
