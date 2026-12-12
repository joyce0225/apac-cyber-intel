import type { VercelRequest, VercelResponse } from "@vercel/node";
import { SENTINEL_KQL_DETECTIONS } from "../src/data/kql-detections.js";

export default function handler(req: VercelRequest, res: VercelResponse) {
  const { attack_type, severity, table } = req.query;

  let rules = SENTINEL_KQL_DETECTIONS;
  if (typeof attack_type === "string" && attack_type !== "ALL") {
    rules = rules.filter((r) => r.attack_type.toLowerCase() === attack_type.toLowerCase());
  }
  if (typeof severity === "string" && severity !== "ALL") {
    rules = rules.filter((r) => r.severity.toLowerCase() === severity.toLowerCase());
  }
  if (typeof table === "string" && table !== "ALL") {
    rules = rules.filter((r) => r.tables.some((t) => t.toLowerCase() === table.toLowerCase()));
  }

  res.setHeader("Content-Type", "application/json; charset=utf-8");
  return res.status(200).json({
    schema: "sentinel-kql-stream/v1",
    generated_at: new Date().toISOString(),
    count: rules.length,
    detections: rules,
  });
}
