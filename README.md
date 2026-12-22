# APAC Cyber Intel (`worldmonitor`-Style Stack)

Multilingual APAC cyber incident tracker modeled after [`koala73/worldmonitor`](https://github.com/koala73/worldmonitor)'s architecture, powered by **`Qwen4-35B-A3B-Cyber`** on Colab GPU.

**Live Dashboard:** **[https://joyce0225.github.io/apac-cyber-intel/](https://joyce0225.github.io/apac-cyber-intel/)** · [GitHub Actions Deploy](https://github.com/joyce0225/apac-cyber-intel/actions/workflows/deploy-pages.yml)

## Architecture
- **Frontend SPA (`src/`)**: Vite + TypeScript + `AppContext` + `maplibre-gl` APAC Threat Map + `analysis.worker.ts` Web Worker.
- **API & Cache (`api/bootstrap.ts`)**: Vercel Serverless endpoint backed by **Upstash Redis** (`apac:incidents:latest` + `apac:seed-meta`), with graceful fallback to sample data.
- **RSS Seed Worker (`scripts/seed-apac-rss.mjs`)**: Railway/Cron worker polling localized APAC Google News RSS (`zh-HK`, `en-HK`, `zh-TW`, `ja`, `ko`, `en-SG`, `en-AU`) + HKCERT.
- **GPU Extraction (`apac_cyber_intel_colab.ipynb`)**: Colab GPU notebook running `sergiogmn/Qwen4-35B-A3B-Cyber-GGUF` via `llama.cpp` (`--mmap`) to classify incidents and publish to `POST /api/bootstrap` or export `incidents.json`.

## Quick Start
```bash
npm install
npm run dev
```

## Deploy
1. Deploy to **Vercel** and set `UPSTASH_REDIS_REST_URL`, `UPSTASH_REDIS_REST_TOKEN`, and `INGEST_API_SECRET`.
2. Run `npm run seed:rss` on **Railway** (cron) to collect APAC headlines.
3. Run `apac_cyber_intel_colab.ipynb` on **Google Colab GPU** to extract structured incidents with `Qwen4-35B-A3B-Cyber`.
