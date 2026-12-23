# AgentLint (`agentlint-x402`)

Deterministic **x402 v1/v2**, **Official MCP Registry `server.json`**, and **A2A / OpenAPI 3.1.0** spec validator for AI agent developers — live on Cloudflare Workers Free + D1, payable via **x402 (Base Mainnet USDC)** or **Self-Serve Prepaid USDC API Keys (`al_live_`)**.

- **Live API & Demo:** `https://agentlint.pulauberapi.workers.dev`
- **Remote MCP Server:** `https://agentlint.pulauberapi.workers.dev/mcp`
- **OpenAPI 3.1.0:** `https://agentlint.pulauberapi.workers.dev/openapi.json`
- **Companion Security Scanner & Radar:** [AgentGuard + AgentPulse](https://agentguard.pulauberapi.workers.dev/radar)

## Endpoints ($0.001 USDC / call)
- `POST /v1/lint/x402` — Catches `maxAmountRequired` inside v2 `accepts[0]` (PayAI HTTP 400 bug), CAIP-2 network errors, missing `PAYMENT-REQUIRED` header, missing `extensions.bazaar`.
- `POST /v1/lint/mcp` — Checks Official MCP Registry `server.json` (`description <= 100` chars, reverse-DNS name, semver, HTTPS remotes) and optional `tools[]` schema hygiene.
- `POST /v1/lint/a2a` — Validates A2A `/.well-known/agent.json` and OpenAPI 3.1.0 `x-payment-info` metadata for `x402scan`.
- `POST /demo/lint` — **Free** inline JSON quick check.
