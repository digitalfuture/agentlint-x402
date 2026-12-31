# AgentLint (`agentlint-x402`)

[![AgentLint — Serverdex Report Card](https://serverdex.io/server/io-github-digitalfuture-agentlint-x402/report-badge.svg)](https://serverdex.io/server/io-github-digitalfuture-agentlint-x402?utm_source=report-badge)

<!-- QUICK_PAY_START -->
## Quick Payment Options (Card or Crypto)

- **💳 Card / Apple Pay (No crypto wallet required):** Buy a prepaid credit pack (**$5 / $10 / $20**, never expires) via [**Polar.sh Checkout**](https://buy.polar.sh/polar_cl_FJa66QZyMpP1QpVxGxYcrYiz4Qd4GBmGywNSV1uySi6) and pass `X-API-Key: DF_LIVE_-...` across **all 9 DigitalFuture REST API & Remote MCP services**.
- **⚡ Dual-Rail `x402` USDC (Pay-Per-Call, Zero API Key):**
  - **Base Mainnet (`eip155:8453`):** `0x09E9519dC2b8492E5A272945e15d70199B8aF6B4`
  - **Solana Mainnet (`solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp`):** `5Krb4iAfhSUapx3Bq6P21WDRLGgCkpGPfHMexaM1kqKy`
- **Pair with AgentGuard ML Scanner & Radar:** https://agentguard.pulauberapi.workers.dev/benchmark
- **🚀 30-Second Quickstart (Claude Code, Cursor, LangGraph, OpenAI Agents):** https://github.com/digitalfuture/mcp-x402-quickstart
<!-- QUICK_PAY_END -->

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
