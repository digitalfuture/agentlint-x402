import type { Env } from "../types.js";
import type { LintStore } from "../storage/d1.js";
import { lintA2ACard, lintMcpManifest, lintX402Spec } from "../linter/engine.js";
import { enforceX402Payment, sanitizeVerifyReason, type X402RouteSpec } from "../x402/middleware.js";
import { claimUsdcApiKey } from "../keys/usdc-keys.js";
import { POLAR_CHECKOUT_URL } from "../keys/polar-keys.js";

interface JsonRpcRequest {
  jsonrpc: "2.0";
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

const TOOL_ALIASES: Record<string, string> = {
  agentlint_info: "get_agentlint_info",
};

const MCP_TOOLS = [
  {
    name: "get_agentlint_info",
    title: "Get AgentLint Info & Pricing",
    description:
      "Free tool returning AgentLint capabilities, live Base & Solana USDC pricing (x402 or prepaid al_live_ API keys), Polar.sh card credits, storefront links, and link to AgentGuard security scanner. Returns JSON with name, version, paidTools, storefronts, and paymentMethods; never fails on valid JSON-RPC calls.",
    inputSchema: { type: "object", properties: {} },
    annotations: { title: "Get AgentLint Info & Pricing", readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  {
    name: "claim_usdc_api_key",
    title: "Claim Prepaid Base USDC API Key",
    description:
      "Free self-serve tool: verify a Base Mainnet USDC transfer (>= $0.10) to AgentLint's payTo address and receive (or top up) a prepaid X-API-Key (al_live_...). Returns JSON with ok, apiKey, and balanceMicroUsdc; returns isError=true if txHash is invalid, already claimed, or below $0.10 USDC.",
    inputSchema: {
      type: "object",
      required: ["txHash"],
      properties: {
        txHash: {
          type: "string",
          description: "Base Mainnet 0x transaction hash (66-char hex) of a confirmed USDC transfer (>= $0.10) to AgentLint PAY_TO_ADDRESS.",
        },
        apiKey: {
          type: "string",
          description: "Optional existing al_live_... API key to top up instead of issuing a new key.",
        },
      },
    },
    annotations: { title: "Claim Prepaid Base USDC API Key", readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
  },
  {
    name: "lint_x402",
    title: "Lint x402 v1/v2 Payload or Endpoint",
    description:
      "Paid ($0.001 USDC via x402 or X-API-Key). Validates an x402 v1/v2 PAYMENT-REQUIRED JSON payload or live HTTPS endpoint (catches v2 maxAmountRequired bugs, missing Bazaar extension, CAIP-2 network errors, price caps). Returns JSON with pass, score (0-100), grade, and issues[]; returns HTTP 402 if unpaid.",
    inputSchema: {
      type: "object",
      properties: {
        payload: { type: "object", description: "HTTP 402 PAYMENT-REQUIRED JSON payload object to validate offline." },
        url: { type: "string", description: "Public HTTPS x402 endpoint URL to probe and lint live." },
        method: {
          type: "string",
          enum: ["GET", "POST"],
          description: "HTTP method to use when probing url for a 402 response (default 'POST').",
        },
      },
    },
    annotations: { title: "Lint x402 v1/v2 Payload or Endpoint", readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
  },
  {
    name: "lint_mcp_manifest",
    title: "Lint MCP Registry server.json & Tools",
    description:
      "Paid ($0.001 USDC via x402 or X-API-Key). Validates an Official MCP Registry server.json manifest (<=100 char description, reverse-DNS name, remotes, semver) and optional tools[] array (annotations, naming consistency). Returns JSON with pass, score (0-100), grade, and issues[]; returns HTTP 402 if unpaid.",
    inputSchema: {
      type: "object",
      properties: {
        serverJson: { type: "object", description: "Official MCP Registry server.json manifest object." },
        tools: { type: "array", description: "Optional MCP tools[] definitions array returned by tools/list." },
      },
    },
    annotations: { title: "Lint MCP Registry server.json & Tools", readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  {
    name: "lint_a2a_card",
    title: "Lint A2A agent.json & OpenAPI 3.1",
    description:
      "Paid ($0.001 USDC via x402 or X-API-Key). Validates A2A /.well-known/agent.json and OpenAPI 3.1.0 /openapi.json (with x-payment-info for x402scan). Returns JSON with pass, score (0-100), grade, and issues[]; returns HTTP 402 if unpaid.",
    inputSchema: {
      type: "object",
      properties: {
        agentCard: { type: "object", description: "A2A /.well-known/agent.json card object to validate." },
        openApi: { type: "object", description: "OpenAPI 3.x /openapi.json specification object to validate." },
      },
    },
    annotations: { title: "Lint A2A agent.json & OpenAPI 3.1", readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
];

const TOOL_PRICES: Record<string, number> = {
  lint_x402: 1000,
  lint_mcp_manifest: 1000,
  lint_a2a_card: 1000,
};

function rpcOk(id: string | number | null | undefined, result: unknown, extraHeaders?: Record<string, string>) {
  return new Response(JSON.stringify({ jsonrpc: "2.0", id: id ?? null, result }), {
    status: 200,
    headers: { "Content-Type": "application/json; charset=utf-8", ...extraHeaders },
  });
}

function rpcErr(id: string | number | null | undefined, code: number, message: string, status = 200) {
  return new Response(JSON.stringify({ jsonrpc: "2.0", id: id ?? null, error: { code, message } }), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8" },
  });
}

export async function handleMcpRequest(
  request: Request,
  env: Env,
  store: LintStore,
  fetchFn: typeof fetch = fetch
): Promise<Response> {
  let body: JsonRpcRequest;
  try {
    body = (await request.json()) as JsonRpcRequest;
  } catch {
    return rpcErr(null, -32700, "Parse error: invalid JSON", 400);
  }
  if (body.jsonrpc !== "2.0" || typeof body.method !== "string") {
    return rpcErr(body.id, -32600, "Invalid JSON-RPC 2.0 request", 400);
  }

  if (body.method === "initialize") {
    return rpcOk(body.id, {
      protocolVersion: "2025-03-26",
      capabilities: { tools: {} },
      serverInfo: { name: env.APP_NAME || "AgentLint", version: env.APP_VERSION || "0.1.1" },
    });
  }
  if (body.method === "ping") return rpcOk(body.id, {});
  if (body.method === "tools/list") return rpcOk(body.id, { tools: MCP_TOOLS });

  if (body.method === "tools/call") {
    const params = body.params ?? {};
    const rawToolName = String(params.name ?? "");
    const toolName = TOOL_ALIASES[rawToolName] ?? rawToolName;
    const args = (params.arguments ?? {}) as Record<string, unknown>;
    const rpcMeta =
      params._meta && typeof params._meta === "object"
        ? (params._meta as Record<string, unknown>)
        : undefined;

    if (toolName === "get_agentlint_info") {
      await store.recordMetric("/mcp:get_agentlint_info", "free");
      return rpcOk(body.id, {
        content: [
          {
            type: "text",
            text: JSON.stringify(
              {
                name: env.APP_NAME || "AgentLint",
                version: env.APP_VERSION || "0.1.1",
                brandPortal: "https://digitalfuture.cloud.run",
                network: env.X402_NETWORK || "eip155:8453",
                payTo: env.PAY_TO_ADDRESS || null,
                paidTools: { lint_x402: "$0.001", lint_mcp_manifest: "$0.001", lint_a2a_card: "$0.001" },
                companionSecurityScanner: "https://agentguard.pulauberapi.workers.dev",
                radarDirectory: "https://agentguard.pulauberapi.workers.dev/radar",
                cardPaymentUrl: POLAR_CHECKOUT_URL,
                storefronts: {
                  agensiSkill: {
                    name: "x402, MCP server.json and OpenAPI 3.1 Spec Auditor",
                    priceUsd: 5,
                    url: "https://www.agensi.io/skills/x402-mcp-server-json-and-openapi-3-1-spec-auditor",
                  },
                  creatorStorefront: "https://www.agensi.io/creators/digitalfuture",
                },
                paymentMethods: [
                  `Card / Apple Pay Prepaid Key (X-API-Key: DF_LIVE_-... via ${POLAR_CHECKOUT_URL} — works across all 8 DigitalFuture services)`,
                  "x402 v2 / v1 (Base USDC eip155:8453 & Solana USDC solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp) via PAYMENT-SIGNATURE / X-PAYMENT or MCP params._meta['x402/payment']",
                  "Prepaid Base USDC API Key (X-API-Key: al_live_... via claim_usdc_api_key or POST /v1/keys/claim)",
                ],
              },
              null,
              2
            ),
          },
        ],
      });
    }

    if (toolName === "claim_usdc_api_key") {
      const claimed = await claimUsdcApiKey(
        {
          txHash: typeof args.txHash === "string" ? args.txHash : undefined,
          apiKey: typeof args.apiKey === "string" ? args.apiKey : undefined,
        },
        env,
        store,
        fetchFn
      );
      await store.recordMetric("/mcp:claim_usdc_api_key", claimed.ok ? "free" : "error");
      return rpcOk(body.id, {
        isError: !claimed.ok,
        content: [{ type: "text", text: JSON.stringify(claimed, null, 2) }],
      });
    }

    const price = TOOL_PRICES[toolName];
    if (!price) return rpcErr(body.id, -32601, `Unknown MCP tool: ${toolName}`);

    const spec: X402RouteSpec = {
      path: `/mcp#${toolName}`,
      method: "POST",
      priceMicroUsdc: price,
      description: `AgentLint MCP tool ${toolName}`,
      inputSchema: MCP_TOOLS.find((t) => t.name === toolName)?.inputSchema ?? {},
      outputExample: { spec: "x402", pass: true, score: 100, grade: "A" },
    };

    const pay = await enforceX402Payment(request, spec, env, fetchFn, { store, rpcMeta });
    if (!pay.allowed && pay.response402) {
      await store.recordMetric(
        pay.verifyRejected
          ? `/mcp:${toolName}:verify_rejected:${sanitizeVerifyReason(pay.verifyReason)}`
          : `/mcp:${toolName}`,
        pay.verifyRejected ? "error" : "challenge_402"
      );
      return pay.response402;
    }

    let result: unknown;
    try {
      if (toolName === "lint_x402") {
        result = await lintX402Spec(
          {
            payload: args.payload && typeof args.payload === "object" ? (args.payload as Record<string, unknown>) : undefined,
            url: typeof args.url === "string" ? args.url : undefined,
            method: args.method === "GET" ? "GET" : "POST",
          },
          fetchFn
        );
      } else if (toolName === "lint_mcp_manifest") {
        result = lintMcpManifest({
          serverJson: args.serverJson && typeof args.serverJson === "object" ? (args.serverJson as Record<string, unknown>) : undefined,
          tools: Array.isArray(args.tools) ? (args.tools as Array<Record<string, unknown>>) : undefined,
        });
      } else if (toolName === "lint_a2a_card") {
        result = lintA2ACard({
          agentCard: args.agentCard && typeof args.agentCard === "object" ? (args.agentCard as Record<string, unknown>) : undefined,
          openApi: args.openApi && typeof args.openApi === "object" ? (args.openApi as Record<string, unknown>) : undefined,
        });
      }
    } catch (err) {
      await store.recordMetric(`/mcp:${toolName}`, "error");
      return rpcErr(body.id, -32000, err instanceof Error ? err.message : "Tool execution failed");
    }

    const extraHeaders: Record<string, string> = {};
    if (pay.paid && pay.settle) {
      const settled = await pay.settle();
      if (settled.paymentResponseHeader) extraHeaders["PAYMENT-RESPONSE"] = settled.paymentResponseHeader;
      if (typeof settled.remainingBalanceMicroUsdc === "number") {
        extraHeaders["X-AgentLint-Balance-MicroUsdc"] = String(settled.remainingBalanceMicroUsdc);
      }
      const routeLabel = pay.paymentMethod === "api_key" ? `/mcp:${toolName}:key` : `/mcp:${toolName}`;
      await store.recordMetric(routeLabel, "paid", settled.ok ? price : 0);
    } else {
      await store.recordMetric(`/mcp:${toolName}`, "free");
    }

    return rpcOk(body.id, { content: [{ type: "text", text: JSON.stringify(result, null, 2) }] }, extraHeaders);
  }

  return rpcErr(body.id, -32601, `Method not found: ${body.method}`);
}
