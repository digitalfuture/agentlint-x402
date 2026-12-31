import type { Env } from "../types.js";

export function buildAgentCard(origin: string, env: Env): Record<string, unknown> {
  return {
    name: env.APP_NAME || "AgentLint",
    description:
      "Deterministic x402 v1/v2, Official MCP Registry server.json, and A2A/OpenAPI spec validator for AI agent developers. Catches PayAI v2 legacy field bugs, description length limits, and x402scan schema gaps before listing.",
    url: origin,
    version: env.APP_VERSION || "0.1.0",
    protocols: {
      mcp: `${origin}/mcp`,
      prepaidUsdcApiKeys: {
        claim: `${origin}/v1/keys/claim`,
        balance: `${origin}/v1/keys/balance`,
        payTo: env.PAY_TO_ADDRESS || "",
        minDepositUsd: 0.1,
      },
      x402: {
        version: 2,
        discovery: `${origin}/.well-known/x402.json`,
        network: env.X402_NETWORK || "eip155:8453",
        asset: env.X402_ASSET || "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
      },
    },
    skills: [
      { id: "lint-x402", name: "x402 v1/v2 Spec & PayAI Compatibility Linter", endpoint: `${origin}/v1/lint/x402`, priceUsd: 0.001 },
      { id: "lint-mcp", name: "Official MCP Registry server.json & Tools Linter", endpoint: `${origin}/v1/lint/mcp`, priceUsd: 0.001 },
      { id: "lint-a2a", name: "A2A agent.json & OpenAPI 3.1 x-payment-info Linter", endpoint: `${origin}/v1/lint/a2a`, priceUsd: 0.001 },
    ],
  };
}

export function buildX402DiscoveryJson(origin: string, env: Env): Record<string, unknown> {
  return {
    x402Version: 2,
    provider: {
      name: env.APP_NAME || "AgentLint",
      website: origin,
      repository: "https://github.com/digitalfuture/agentlint-x402",
      mcp: `${origin}/mcp`,
      agentCard: `${origin}/.well-known/agent.json`,
      tags: ["x402", "mcp", "a2a", "linter", "validator", "openapi", "devtools"],
    },
    facilitator: env.X402_FACILITATOR_URL || "https://facilitator.payai.network",
    payTo: env.PAY_TO_ADDRESS || "0x0000000000000000000000000000000000000000",
    network: env.X402_NETWORK || "eip155:8453",
    asset: env.X402_ASSET || "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
    endpoints: [
      {
        url: `${origin}/v1/lint/x402`,
        method: "POST",
        priceUsd: "0.001",
        amount: "1000",
        description: "Lint an x402 v1/v2 PAYMENT-REQUIRED payload or live HTTPS endpoint for PayAI/Coinbase compatibility.",
      },
      {
        url: `${origin}/v1/lint/mcp`,
        method: "POST",
        priceUsd: "0.001",
        amount: "1000",
        description: "Lint an Official MCP Registry server.json manifest and optional tools[] array before publishing.",
      },
      {
        url: `${origin}/v1/lint/a2a`,
        method: "POST",
        priceUsd: "0.001",
        amount: "1000",
        description: "Lint A2A /.well-known/agent.json and OpenAPI 3.1.0 /openapi.json x-payment-info discovery metadata.",
      },
    ],
  };
}

export function buildLlmsTxt(origin: string, env: Env): string {
  const network = env.X402_NETWORK || "eip155:8453";
  return `# AgentLint — x402, MCP & A2A Spec Validator

> Deterministic validator for x402 v1/v2 payment payloads, Official MCP Registry server.json manifests, and A2A/OpenAPI discovery documents. Pay-per-call via x402 (${network}) or prepaid Base USDC API key.

## Discovery & Free Demo
- Free quick lint demo: POST ${origin}/demo/lint
- x402 Manifest: ${origin}/.well-known/x402.json
- OpenAPI 3.1.0: ${origin}/openapi.json
- A2A Agent Card: ${origin}/.well-known/agent.json
- Remote MCP Server: ${origin}/mcp

## Paid Endpoints ($0.001 USDC / call)
- POST ${origin}/v1/lint/x402: Validate x402 v1/v2 JSON or live HTTPS endpoint (catches v2 maxAmountRequired bugs, missing Bazaar extension, CAIP-2 errors).
- POST ${origin}/v1/lint/mcp: Validate server.json (<=100 char description, reverse-DNS name, remotes) and optional tools[].
- POST ${origin}/v1/lint/a2a: Validate A2A agent.json & OpenAPI 3.1.0 x-payment-info metadata.

## Self-Serve Base USDC Prepaid API Keys
- POST ${origin}/v1/keys/claim (or MCP claim_usdc_api_key): txHash (>= $0.10 USDC on Base) -> instant al_live_... key.
- GET ${origin}/v1/keys/balance: Check remaining micro-USDC balance.

## Companion Security & Discovery Suite
- Deep MCP tool-poisoning & x402 runtime audit: https://agentguard.pulauberapi.workers.dev
- Live AgentPulse x402 Safety Radar (300+ endpoints): https://agentguard.pulauberapi.workers.dev/radar
`;
}

export function renderLandingHtml(origin: string, env: Env): string {
  const version = env.APP_VERSION || "0.1.0";
  const network = env.X402_NETWORK || "eip155:8453";
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>AgentLint — x402, MCP &amp; A2A Spec Validator</title>
  <style>
    :root { --bg: #0b0f17; --card: #121826; --border: #232d42; --text: #e6edf7; --muted: #94a3b8; --accent: #f59e0b; --ok: #22c55e; }
    * { box-sizing: border-box; }
    body { margin: 0; font-family: ui-sans-serif, system-ui, sans-serif; background: var(--bg); color: var(--text); line-height: 1.55; }
    .wrap { max-width: 960px; margin: 0 auto; padding: 40px 20px 80px; }
    .badge { display: inline-block; padding: 4px 10px; border-radius: 999px; font-size: 12px; font-weight: 600; background: rgba(245,158,11,0.14); color: var(--accent); border: 1px solid rgba(245,158,11,0.35); }
    h1 { font-size: 2.2rem; margin: 14px 0 8px; }
    .sub { color: var(--muted); font-size: 1.05rem; max-width: 740px; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 14px; margin: 28px 0; }
    .card { background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 18px; }
    .card h3 { margin: 0 0 6px; font-size: 1rem; }
    .price { color: var(--ok); font-weight: 700; font-size: 0.9rem; margin-bottom: 8px; }
    .card p { margin: 0; color: var(--muted); font-size: 0.88rem; }
    .cta { margin: 26px 0; padding: 16px 18px; border-radius: 12px; background: rgba(56,189,248,0.08); border: 1px solid rgba(56,189,248,0.28); font-size: 0.94rem; }
    .cta a { color: #38bdf8; font-weight: 600; text-decoration: none; }
    textarea { width: 100%; min-height: 150px; background: #070a10; color: var(--text); border: 1px solid var(--border); border-radius: 10px; padding: 12px; font-family: ui-monospace, monospace; font-size: 0.85rem; }
    button { margin-top: 10px; background: var(--accent); color: #161004; border: 0; border-radius: 8px; padding: 10px 18px; font-weight: 700; cursor: pointer; }
    pre { background: #070a10; border: 1px solid var(--border); border-radius: 10px; padding: 14px; overflow-x: auto; font-size: 0.84rem; color: #cbd5e1; }
    .links { display: flex; flex-wrap: wrap; gap: 10px; margin-top: 18px; }
    .links a { color: var(--accent); text-decoration: none; font-size: 0.9rem; border: 1px solid var(--border); padding: 6px 12px; border-radius: 8px; background: var(--card); }
    #out { margin-top: 14px; display: none; }
  </style>
</head>
<body>
  <div class="wrap">
    <span class="badge">x402 v1/v2 · MCP Registry · A2A/OpenAPI · ${network} · v${version}</span>
    <h1>AgentLint</h1>
    <p class="sub">Catch broken x402 v2 payment payloads (like legacy <code>maxAmountRequired</code> HTTP 400 errors on PayAI), MCP Registry <code>server.json</code> rejections, and missing OpenAPI <code>x-payment-info</code> metadata before you ship.</p>

    <div style="margin: 20px 0; padding: 18px 20px; border: 1px solid #334155; border-radius: 12px; background: rgba(15, 23, 42, 0.85); color: #e2e8f0;">
      <div style="display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:14px;">
        <div style="max-width:560px;">
          <div style="font-size:16px; font-weight:700; color:#f8fafc; margin-bottom:4px;">Buy Prepaid API Credits by Card ($5 / $10 / $20)</div>
          <div style="font-size:13px; color:#94a3b8; line-height:1.45;">No crypto wallet needed. Pay with Visa, Mastercard, or Apple Pay via Polar.sh and get an instant <code style="color:#7dd3fc;">X-API-Key: DF_LIVE_-...</code> key valid across all 8 DigitalFuture API &amp; Remote MCP services (1,000–20,000 calls, never expires).</div>
        </div>
        <a href="https://buy.polar.sh/polar_cl_FJa66QZyMpP1QpVxGxYcrYiz4Qd4GBmGywNSV1uySi6" target="_blank" rel="noopener" style="display:inline-block; padding:10px 18px; border-radius:8px; background:#38bdf8; color:#0f172a; font-weight:700; font-size:14px; text-decoration:none; white-space:nowrap;">Buy Credits by Card →</a>
      </div>
    </div>

    <div class="links">
      <a href="/openapi.json">openapi.json</a>
      <a href="/.well-known/x402.json">x402.json</a>
      <a href="/.well-known/agent.json">A2A agent.json</a>
      <a href="/llms.txt">llms.txt</a>
      <a href="/health">Health</a>
      <a href="https://github.com/digitalfuture/agentlint-x402">GitHub</a>
      <a href="https://serverdex.io/server/io-github-digitalfuture-agentlint-x402?utm_source=badge">Serverdex</a>
    </div>

    <div class="grid">
      <div class="card">
        <h3>POST /v1/lint/x402</h3>
        <div class="price">$0.001 USDC / call</div>
        <p>Validates 402 JSON payloads or live HTTPS endpoints for PayAI &amp; Coinbase v1/v2 compatibility, CAIP-2 IDs, USDC contract &amp; Bazaar schema.</p>
      </div>
      <div class="card">
        <h3>POST /v1/lint/mcp</h3>
        <div class="price">$0.001 USDC / call</div>
        <p>Checks Official MCP Registry <code>server.json</code> (&lt;=100 char description, reverse-DNS name, remotes, semver) plus tool schema hygiene.</p>
      </div>
      <div class="card">
        <h3>POST /v1/lint/a2a</h3>
        <div class="price">$0.001 USDC / call</div>
        <p>Validates A2A <code>agent.json</code> and OpenAPI 3.1.0 <code>x-payment-info</code> extensions required by directories like x402scan.</p>
      </div>
    </div>

    <div class="cta">
      Passed spec linting? Run deep MCP tool-poisoning &amp; runtime x402 safety audits on <a href="https://agentguard.pulauberapi.workers.dev">AgentGuard</a> and compare live providers on <a href="https://agentguard.pulauberapi.workers.dev/radar">AgentPulse Radar</a> (300+ indexed endpoints).
    </div>

    <h2>Live Free Demo — Lint an x402 v2 Payload</h2>
    <textarea id="demoInput">{
  "spec": "x402",
  "payload": {
    "x402Version": 2,
    "accepts": [{
      "scheme": "exact",
      "network": "eip155:8453",
      "asset": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
      "amount": "2000",
      "maxAmountRequired": "2000",
      "payTo": "0x09E9519dC2b8492E5A272945e15d70199B8aF6B4",
      "maxTimeoutSeconds": 60
    }]
  }
}</textarea>
    <button onclick="runDemo()">Lint Spec (Free Demo)</button>
    <pre id="out"></pre>

    <div style="margin-top:42px;padding-top:20px;border-top:1px solid var(--border);display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:12px;">
      <span style="color:var(--muted);font-size:0.85rem;">Official MCP Registry: <code>io.github.digitalfuture/agentlint-x402</code> · Companion to <code>agentguard-x402</code></span>
      <a href="https://paidbybots.com/?search=pulauberapi" style="color:var(--accent);font-size:0.85rem;">Portfolio on paidbybots →</a>
    </div>
  </div>
  <script>
    async function runDemo() {
      const out = document.getElementById("out");
      out.style.display = "block";
      out.textContent = "Linting...";
      try {
        const res = await fetch("/demo/lint", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: document.getElementById("demoInput").value
        });
        out.textContent = JSON.stringify(await res.json(), null, 2);
      } catch (e) {
        out.textContent = "Error: " + e.message;
      }
    }
  </script>
</body>
</html>`;
}
