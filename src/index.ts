import type { Env } from "./types.js";
import { getStore, type LintStore } from "./storage/d1.js";
import { lintA2ACard, lintMcpManifest, lintX402Spec } from "./linter/engine.js";
import { enforceX402Payment, sanitizeVerifyReason, type X402RouteSpec } from "./x402/middleware.js";
import { claimUsdcApiKey, extractApiKey, lookupApiKeyBalance } from "./keys/usdc-keys.js";
import { D1PolarBillingStore, isPolarApiKey, resolvePolarApiKey } from "./keys/polar-keys.js";
import { handleMcpRequest } from "./mcp/handler.js";
import { buildAgentCard, buildLlmsTxt, buildX402DiscoveryJson, renderLandingHtml } from "./web/landing.js";

const CORS_HEADERS: Record<string, string> = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization, X-API-Key, PAYMENT-SIGNATURE, X-PAYMENT",
  "Access-Control-Expose-Headers": "PAYMENT-REQUIRED, PAYMENT-RESPONSE, X-AgentLint-Balance-MicroUsdc",
};

function withCors(res: Response): Response {
  const headers = new Headers(res.headers);
  for (const [k, v] of Object.entries(CORS_HEADERS)) headers.set(k, v);
  return new Response(res.body, { status: res.status, statusText: res.statusText, headers });
}

function jsonResponse(data: unknown, status = 200, extraHeaders?: Record<string, string>): Response {
  return withCors(
    new Response(JSON.stringify(data, null, 2), {
      status,
      headers: { "Content-Type": "application/json; charset=utf-8", ...extraHeaders },
    })
  );
}

const ROUTE_SPECS: Record<string, X402RouteSpec> = {
  "/v1/lint/x402": {
    path: "/v1/lint/x402",
    method: "POST",
    priceMicroUsdc: 1000,
    description:
      "Validate an x402 v1/v2 PAYMENT-REQUIRED JSON payload or live HTTPS endpoint for PayAI/Coinbase compatibility and Bazaar schema.",
    inputSchema: {
      type: "object",
      properties: {
        payload: { type: "object" },
        url: { type: "string" },
        method: { type: "string", enum: ["GET", "POST"] },
      },
    },
    outputExample: { spec: "x402", pass: true, score: 100, grade: "A", findings: [] },
  },
  "/v1/lint/mcp": {
    path: "/v1/lint/mcp",
    method: "POST",
    priceMicroUsdc: 1000,
    description:
      "Validate an Official MCP Registry server.json manifest (<=100 char description, reverse-DNS name, remotes, semver) and optional tools[] list.",
    inputSchema: {
      type: "object",
      properties: {
        serverJson: { type: "object" },
        tools: { type: "array" },
      },
    },
    outputExample: { spec: "mcp", pass: true, score: 100, grade: "A", findings: [] },
  },
  "/v1/lint/a2a": {
    path: "/v1/lint/a2a",
    method: "POST",
    priceMicroUsdc: 1000,
    description:
      "Validate an A2A /.well-known/agent.json card and OpenAPI 3.1.0 /openapi.json document (x-payment-info, info.contact.email).",
    inputSchema: {
      type: "object",
      properties: {
        agentCard: { type: "object" },
        openApi: { type: "object" },
      },
    },
    outputExample: { spec: "a2a", pass: true, score: 100, grade: "A", findings: [] },
  },
};

export interface HandlerDeps {
  store?: LintStore;
  fetchFn?: typeof fetch;
}

export async function handleRequest(request: Request, env: Env, deps: HandlerDeps = {}): Promise<Response> {
  const url = new URL(request.url);
  const path = url.pathname;
  const store = deps.store ?? getStore(env.DB);
  const fetchFn = deps.fetchFn ?? fetch;

  if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: CORS_HEADERS });

  if (request.method === "GET" && path === "/") {
    return withCors(
      new Response(renderLandingHtml(url.origin, env), {
        status: 200,
        headers: { "Content-Type": "text/html; charset=utf-8" },
      })
    );
  }
  if (request.method === "GET" && path === "/favicon.ico") {
    const bytes = Uint8Array.from(
      atob(
        "AAABAAEAEBAAAAEAIACKAAAAFgAAAIlQTkcNChoKAAAADUlIRFIAAAAQAAAAEAgGAAAAH/P/YQAAAFFJREFUeNpjUNZ1+k8JZgAR3PziZGHaG2Cx9wcYk2UATDM+Q3AagK4ZlyFYDcCmAZchGAagK3z04gMY4zKE+gZQ7AWqBCJVopEqCYm+eYESDAA40KQwEmzfKgAAAABJRU5ErkJggg=="
      ),
      (c) => c.charCodeAt(0)
    );
    return withCors(
      new Response(bytes, { status: 200, headers: { "Content-Type": "image/x-icon", "Cache-Control": "public, max-age=86400" } })
    );
  }
  if (request.method === "GET" && path === "/.well-known/agent.json") {
    return jsonResponse(buildAgentCard(url.origin, env));
  }
  if (request.method === "GET" && path === "/.well-known/x402.json") {
    return jsonResponse(buildX402DiscoveryJson(url.origin, env));
  }
  if (request.method === "GET" && path === "/.well-known/paidbybots-claim.txt") {
    return withCors(
      new Response("paidbybots-claim: 8d3aac3e08bd8917ae16dca901f74c487b48913d022079c779dae4436ee3f916\n", {
        status: 200,
        headers: { "Content-Type": "text/plain; charset=utf-8" },
      })
    );
  }
  if (request.method === "GET" && path === "/.well-known/x402") {
    return jsonResponse({
      version: 1,
      resources: Object.values(ROUTE_SPECS).map((r) => `${url.origin}${r.path}`),
    });
  }
  if (request.method === "GET" && path === "/openapi.json") {
    const paths: Record<string, Record<string, unknown>> = {};
    for (const r of Object.values(ROUTE_SPECS)) {
      paths[r.path] = {
        [r.method.toLowerCase()]: {
          operationId: r.path.replace(/^\/+|\/+$/g, "").replace(/[^a-zA-Z0-9]+/g, "_"),
          summary: r.description.slice(0, 100),
          description: r.description,
          requestBody: {
            required: true,
            content: { "application/json": { schema: r.inputSchema } },
          },
          responses: {
            "200": {
              description: "Lint report returned",
              content: { "application/json": { schema: { type: "object" }, example: r.outputExample } },
            },
            "402": { description: "Payment Required (x402 v2 Base Mainnet USDC)" },
          },
          "x-payment-info": {
            protocols: [{ x402: {} }],
            price: { mode: "fixed", currency: "USD", amount: (r.priceMicroUsdc / 1_000_000).toFixed(3) },
          },
        },
      };
    }
    return jsonResponse({
      openapi: "3.1.0",
      info: {
        title: env.APP_NAME || "AgentLint",
        version: env.APP_VERSION || "0.1.0",
        description: "Deterministic x402 v1/v2, Official MCP Registry server.json, and A2A/OpenAPI spec linter.",
        contact: { name: "DigitalFuture", email: "contact@pulauberapi.workers.dev", url: "https://github.com/digitalfuture" },
      },
      servers: [{ url: url.origin }],
      paths,
    });
  }
  if (request.method === "GET" && path === "/llms.txt") {
    return withCors(
      new Response(buildLlmsTxt(url.origin, env), {
        status: 200,
        headers: { "Content-Type": "text/plain; charset=utf-8" },
      })
    );
  }
  if (request.method === "GET" && path === "/health") {
    return jsonResponse({
      status: "ok",
      name: env.APP_NAME || "AgentLint",
      version: env.APP_VERSION || "0.1.0",
      x402Enabled: env.X402_ENABLED !== "false",
      network: env.X402_NETWORK || "eip155:8453",
      storage: env.DB ? "d1" : "memory",
      metrics: await store.getMetricsSummary(),
    });
  }

  // Free capped demo linter (accepts inline JSON only, max 8KB)
  if (request.method === "POST" && path === "/demo/lint") {
    const raw = await request.text();
    if (raw.length > 8192) {
      return jsonResponse({ error: "Free demo is limited to 8KB inline JSON. Use /v1/lint/* ($0.001 USDC) for live URLs and larger specs." }, 400);
    }
    let body: Record<string, unknown>;
    try {
      body = JSON.parse(raw) as Record<string, unknown>;
    } catch {
      return jsonResponse({ error: "Invalid JSON body" }, 400);
    }
    const spec = String(body.spec || "x402").toLowerCase();
    let result: unknown;
    if (spec === "mcp") {
      result = lintMcpManifest({
        serverJson: body.serverJson && typeof body.serverJson === "object" ? (body.serverJson as Record<string, unknown>) : undefined,
        tools: Array.isArray(body.tools) ? (body.tools as Array<Record<string, unknown>>) : undefined,
      });
    } else if (spec === "a2a") {
      result = lintA2ACard({
        agentCard: body.agentCard && typeof body.agentCard === "object" ? (body.agentCard as Record<string, unknown>) : undefined,
        openApi: body.openApi && typeof body.openApi === "object" ? (body.openApi as Record<string, unknown>) : undefined,
      });
    } else {
      result = await lintX402Spec(
        {
          payload: body.payload && typeof body.payload === "object" ? (body.payload as Record<string, unknown>) : undefined,
        },
        fetchFn
      );
    }
    await store.recordMetric("/demo/lint", "free");
    return jsonResponse(result);
  }

  if (request.method === "POST" && path === "/v1/keys/claim") {
    let body: Record<string, unknown>;
    try {
      body = (await request.json()) as Record<string, unknown>;
    } catch {
      return jsonResponse({ error: "Invalid JSON body" }, 400);
    }
    const res = await claimUsdcApiKey(
      {
        txHash: typeof body.txHash === "string" ? body.txHash : undefined,
        apiKey: typeof body.apiKey === "string" ? body.apiKey : undefined,
      },
      env,
      store,
      fetchFn
    );
    await store.recordMetric("/v1/keys/claim", res.ok ? "free" : "error");
    return jsonResponse(res, res.status);
  }

  if (request.method === "GET" && path === "/v1/keys/balance") {
    const apiKey = extractApiKey(request);
    if (!apiKey) {
      return jsonResponse(
        { error: "Pass X-API-Key: al_live_... or DF_LIVE_-... (or Authorization: Bearer al_live_...) header." },
        401
      );
    }
    let rec = null;
    if (isPolarApiKey(apiKey)) {
      const billingStore = env.BILLING_DB ? new D1PolarBillingStore(env.BILLING_DB) : store;
      const resolved = await resolvePolarApiKey(apiKey, billingStore, fetchFn);
      if (!resolved.ok || !resolved.record) {
        return jsonResponse({ error: "API key not found or inactive.", reason: resolved.reason || "api_key_invalid" }, 404);
      }
      rec = resolved.record;
    } else {
      rec = await lookupApiKeyBalance(apiKey, store);
    }
    if (!rec) return jsonResponse({ error: "API key not found." }, 404);
    await store.recordMetric("/v1/keys/balance", "free");
    return jsonResponse({
      keyPrefix: rec.keyPrefix,
      balanceMicroUsdc: rec.balanceMicroUsdc,
      balanceUsd: Number((rec.balanceMicroUsdc / 1e6).toFixed(6)),
      totalDepositedMicroUsdc: rec.totalDepositedMicroUsdc,
      totalSpentMicroUsdc: rec.totalSpentMicroUsdc,
      callsCount: rec.callsCount,
      createdAt: rec.createdAt,
      lastUsedAt: rec.lastUsedAt,
    });
  }

  if (request.method === "POST" && path === "/mcp") {
    return withCors(await handleMcpRequest(request, env, store, fetchFn));
  }

  const spec = ROUTE_SPECS[path];
  if (request.method === "POST" && spec) {
    const pay = await enforceX402Payment(request, spec, env, fetchFn, { store });
    if (!pay.allowed && pay.response402) {
      await store.recordMetric(
        pay.verifyRejected ? `${path}:verify_rejected:${sanitizeVerifyReason(pay.verifyReason)}` : path,
        pay.verifyRejected ? "error" : "challenge_402"
      );
      return withCors(pay.response402);
    }

    let body: Record<string, unknown>;
    try {
      body = (await request.json()) as Record<string, unknown>;
    } catch {
      await store.recordMetric(path, "error");
      return jsonResponse({ error: "Invalid JSON body (not charged)" }, 400);
    }

    let result: unknown;
    try {
      if (path === "/v1/lint/x402") {
        result = await lintX402Spec(
          {
            payload: body.payload && typeof body.payload === "object" ? (body.payload as Record<string, unknown>) : undefined,
            url: typeof body.url === "string" ? body.url : undefined,
            method: body.method === "GET" ? "GET" : "POST",
          },
          fetchFn
        );
      } else if (path === "/v1/lint/mcp") {
        result = lintMcpManifest({
          serverJson: body.serverJson && typeof body.serverJson === "object" ? (body.serverJson as Record<string, unknown>) : undefined,
          tools: Array.isArray(body.tools) ? (body.tools as Array<Record<string, unknown>>) : undefined,
        });
      } else if (path === "/v1/lint/a2a") {
        result = lintA2ACard({
          agentCard: body.agentCard && typeof body.agentCard === "object" ? (body.agentCard as Record<string, unknown>) : undefined,
          openApi: body.openApi && typeof body.openApi === "object" ? (body.openApi as Record<string, unknown>) : undefined,
        });
      }
    } catch (err) {
      await store.recordMetric(path, "error");
      return jsonResponse({ error: err instanceof Error ? err.message : "Processing failed (not charged)" }, 400);
    }

    const extraHeaders: Record<string, string> = {};
    if (pay.paid && pay.settle) {
      const settled = await pay.settle();
      if (settled.paymentResponseHeader) extraHeaders["PAYMENT-RESPONSE"] = settled.paymentResponseHeader;
      if (typeof settled.remainingBalanceMicroUsdc === "number") {
        extraHeaders["X-AgentLint-Balance-MicroUsdc"] = String(settled.remainingBalanceMicroUsdc);
      }
      const routeLabel = pay.paymentMethod === "api_key" ? `${path}:key` : path;
      await store.recordMetric(routeLabel, "paid", settled.ok ? spec.priceMicroUsdc : 0);
    } else {
      await store.recordMetric(path, "free");
    }

    return jsonResponse(result, 200, extraHeaders);
  }

  return jsonResponse({ error: "Not found", docs: `${url.origin}/llms.txt` }, 404);
}

export default {
  fetch(request: Request, env: Env): Promise<Response> {
    return handleRequest(request, env);
  },
};
