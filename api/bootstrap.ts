import type { VercelRequest, VercelResponse } from "@vercel/node";
import { Redis } from "@upstash/redis";
import { SAMPLE_BOOTSTRAP } from "../src/data/sample-incidents.js";
import type { BootstrapPayload, Incident, SeedMeta } from "../src/types.js";

const REDIS_INCIDENTS_KEY = "apac:incidents:latest";
const REDIS_META_KEY = "apac:seed-meta";

function getRedis(): Redis | null {
  if (!process.env.UPSTASH_REDIS_REST_URL || !process.env.UPSTASH_REDIS_REST_TOKEN) {
    return null;
  }
  return new Redis({
    url: process.env.UPSTASH_REDIS_REST_URL,
    token: process.env.UPSTASH_REDIS_REST_TOKEN,
  });
}

export default async function handler(req: VercelRequest, res: VercelResponse) {
  const redis = getRedis();

  // POST: Allow Colab GPU (Qwen4-35B-A3B-Cyber) or Railway seed worker to publish enriched read-model
  if (req.method === "POST") {
    const secret = process.env.INGEST_API_SECRET;
    if (secret && req.headers["x-ingest-secret"] !== secret) {
      return res.status(401).json({ error: "Unauthorized" });
    }
    if (!redis) {
      return res.status(503).json({ error: "Upstash Redis not configured" });
    }
    const body = req.body as Partial<BootstrapPayload>;
    if (!Array.isArray(body?.incidents)) {
      return res.status(400).json({ error: "Missing incidents array" });
    }
    const meta: SeedMeta = {
      generated_at: body.meta?.generated_at || new Date().toISOString(),
      llm_model: body.meta?.llm_model || "sergiogmn/Qwen4-35B-A3B-Cyber-GGUF",
      embedding_model: body.meta?.embedding_model || "intfloat/multilingual-e5-small",
      raw_articles_ingested: body.meta?.raw_articles_ingested || 0,
      candidate_clusters: body.meta?.candidate_clusters || 0,
      confirmed_incidents: body.incidents.length,
      source: "upstash-redis",
    };
    await Promise.all([
      redis.set(REDIS_INCIDENTS_KEY, body.incidents),
      redis.set(REDIS_META_KEY, meta),
    ]);
    return res.status(200).json({ ok: true, confirmed_incidents: body.incidents.length });
  }

  // GET: Fast edge-cached bootstrap hydration
  if (redis) {
    try {
      const [incidents, meta] = await Promise.all([
        redis.get<Incident[]>(REDIS_INCIDENTS_KEY),
        redis.get<SeedMeta>(REDIS_META_KEY),
      ]);
      if (Array.isArray(incidents) && incidents.length > 0 && meta) {
        return res.status(200).json({ meta: { ...meta, source: "upstash-redis" }, incidents });
      }
    } catch (err) {
      console.error("Redis bootstrap read failed, falling back to sample:", err);
    }
  }

  return res.status(200).json(SAMPLE_BOOTSTRAP);
}
