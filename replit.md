# SecureScan

Plataforma de análise de segurança web para PMEs brasileiras. Usuários cadastram domínios, disparam scans e recebem um score de segurança com vulnerabilidades detalhadas e recomendações de correção.

## Run & Operate

- `pnpm --filter @workspace/api-server run dev` — run the API server (port 8080)
- `pnpm --filter @workspace/secure-scan run dev` — run the frontend (port 25320)
- `pnpm run typecheck` — full typecheck across all packages
- `pnpm run build` — typecheck + build all packages
- `pnpm --filter @workspace/api-spec run codegen` — regenerate API hooks and Zod schemas from the OpenAPI spec
- `pnpm --filter @workspace/db run push` — push DB schema changes (dev only)
- Required env: `DATABASE_URL` — Postgres connection string, `CLERK_PUBLISHABLE_KEY`, `CLERK_SECRET_KEY`, `VITE_CLERK_PUBLISHABLE_KEY`

## Stack

- pnpm workspaces, Node.js 24, TypeScript 5.9
- Frontend: React 18 + Vite + Tailwind v4 + shadcn/ui + Recharts + Framer Motion
- Backend: Express 5 (Node.js)
- Auth: Clerk (Replit-managed)
- DB: PostgreSQL + Drizzle ORM
- Validation: Zod (`zod/v4`), `drizzle-zod`
- API codegen: Orval (from OpenAPI spec)
- Build: esbuild (CJS bundle)

## Where things live

- `lib/api-spec/openapi.yaml` — OpenAPI contract (source of truth)
- `lib/db/src/schema/` — DB schema: users, sites, scans, findings
- `artifacts/api-server/src/routes/` — Express route handlers (health, sites, scans, dashboard)
- `artifacts/api-server/src/lib/scanEngine.ts` — Security scan engine (SSL, HTTP headers, file exposure, tech detection)
- `artifacts/api-server/src/middlewares/` — Clerk proxy + requireAuth middleware
- `artifacts/secure-scan/src/pages/` — Frontend pages (landing, dashboard, sites, site-detail)
- `artifacts/secure-scan/src/lib/` — queryClient, score-utils, utils

## Architecture decisions

- Scan engine is a Node.js-native module using `https`, `http`, and `tls` — no Python/Playwright for MVP; suitable for initial phase
- Scans run fire-and-forget (async background process) — the POST /trigger returns immediately with `status: pending`
- User identity stored via Clerk user ID (string) in the sites table — no separate user provisioning needed for MVP
- Score is a weighted average: SSL 35%, Headers 30%, Exposure 20%, Tech 15%
- OpenAPI-first with Orval codegen — frontend uses generated React Query hooks exclusively

## Product

- Landing page with domain input CTA
- Sign up / Sign in via Clerk (email + Google/GitHub)
- Dashboard with aggregate metrics and recent scan history
- Sites management: add domain, trigger scan, delete site
- Site detail: score breakdown by category, findings sorted by severity, scan history chart
- Findings include title, description, evidence, and actionable recommendations

## Scan modules (MVP)

1. **SSL/TLS** — certificate validity, expiry, self-signed detection, protocol version
2. **HTTP Security Headers** — CSP, X-Frame-Options, HSTS, X-Content-Type-Options, Referrer-Policy
3. **File Exposure** — .env, .git, wp-config.php, phpinfo.php, backup.sql, .htaccess
4. **Technology fingerprinting** — server headers, version exposure

## Pricing plans

- Gratuito: R$ 0 / 1 site / 5 scans/mês
- Profissional: R$ 97/mês / 10 sites / 100 scans
- Enterprise: R$ 497/mês / ilimitado

## User preferences

_Populate as you build — explicit user instructions worth remembering across sessions._

## Gotchas

- After any OpenAPI spec change: run `pnpm --filter @workspace/api-spec run codegen` before touching routes or frontend hooks
- Clerk: `@clerk/themes` must be installed separately in `@workspace/secure-scan`
- DB push uses `pnpm --filter @workspace/db run push`; use `run push-force` if column conflicts occur
- The scan engine's `runScan()` is fire-and-forget — callers must not await it in the request handler

## Pointers

- See the `pnpm-workspace` skill for workspace structure, TypeScript setup, and package details
