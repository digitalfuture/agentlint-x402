import type { LintFinding, LintReport } from "../types.js";

const BASE_USDC = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913";
const AGENTGUARD_ORIGIN = "https://agentguard.pulauberapi.workers.dev";

function gradeFromScore(score: number): "A" | "B" | "C" | "D" | "F" {
  if (score >= 90) return "A";
  if (score >= 75) return "B";
  if (score >= 60) return "C";
  if (score >= 40) return "D";
  return "F";
}

function finalizeReport(
  spec: "x402" | "mcp" | "a2a",
  checksPassed: number,
  findings: LintFinding[],
  recommendation: string,
  metadata?: Record<string, unknown>
): LintReport {
  const errorsCount = findings.filter((f) => f.severity === "error").length;
  const warningsCount = findings.filter((f) => f.severity === "warning").length;
  const penalty = errorsCount * 20 + warningsCount * 7;
  const score = Math.max(0, Math.min(100, 100 - penalty));
  return {
    spec,
    pass: errorsCount === 0,
    score,
    grade: gradeFromScore(score),
    checksPassed,
    errorsCount,
    warningsCount,
    findings,
    metadata,
    nextStep: {
      securityScan:
        spec === "mcp"
          ? `${AGENTGUARD_ORIGIN}/v1/scan/mcp`
          : `${AGENTGUARD_ORIGIN}/v1/scan/x402`,
      radarDirectory: `${AGENTGUARD_ORIGIN}/radar`,
      recommendation,
    },
    lintedAt: new Date().toISOString(),
  };
}

function isPrivateOrUnsafeUrl(raw: string): boolean {
  try {
    const u = new URL(raw);
    if (u.protocol !== "https:" && u.protocol !== "http:") return true;
    const h = u.hostname.toLowerCase();
    if (
      h === "localhost" ||
      h === "127.0.0.1" ||
      h === "0.0.0.0" ||
      h === "::1" ||
      h.startsWith("10.") ||
      h.startsWith("192.168.") ||
      h.startsWith("169.254.") ||
      /^172\.(1[6-9]|2\d|3[01])\./.test(h) ||
      h.endsWith(".local") ||
      h.endsWith(".internal")
    ) {
      return true;
    }
    return false;
  } catch {
    return true;
  }
}

export async function lintX402Spec(
  input: { payload?: Record<string, unknown>; url?: string; method?: "GET" | "POST" },
  fetchFn: typeof fetch = fetch
): Promise<LintReport> {
  const findings: LintFinding[] = [];
  let checksPassed = 0;
  let payload = input.payload;
  const meta: Record<string, unknown> = {};

  if (!payload && typeof input.url === "string" && input.url.trim()) {
    const targetUrl = input.url.trim();
    if (isPrivateOrUnsafeUrl(targetUrl)) {
      findings.push({
        code: "X402-SSRF-BLOCKED",
        severity: "error",
        field: "url",
        message: "Target URL is invalid or points to a private/local address.",
        fix: "Provide a public https:// endpoint URL.",
      });
      return finalizeReport(
        "x402",
        checksPassed,
        findings,
        "After fixing URL validation, run a full security & reputation audit on AgentGuard /v1/scan/x402.",
        meta
      );
    }
    if (!targetUrl.startsWith("https://")) {
      findings.push({
        code: "X402-NO-TLS",
        severity: "warning",
        field: "url",
        message: "Endpoint does not use HTTPS; buyer agents may reject unencrypted 402 endpoints.",
        fix: "Serve the endpoint over HTTPS (TLS).",
      });
    } else {
      checksPassed += 1;
    }

    const method = input.method === "GET" ? "GET" : "POST";
    const res = await fetchFn(targetUrl, {
      method,
      headers: method === "POST" ? { "Content-Type": "application/json", Accept: "application/json" } : { Accept: "application/json" },
      body: method === "POST" ? "{}" : undefined,
    });
    meta.httpStatus = res.status;
    if (res.status !== 402) {
      findings.push({
        code: "X402-NOT-402",
        severity: "error",
        field: "httpStatus",
        message: `Expected HTTP 402 Payment Required, got HTTP ${res.status}.`,
        fix: "Return status 402 with JSON body and base64 PAYMENT-REQUIRED header when no payment header is sent.",
      });
    } else {
      checksPassed += 1;
    }

    const prHeader = res.headers.get("payment-required");
    if (!prHeader) {
      findings.push({
        code: "X402-MISSING-HEADER",
        severity: "warning",
        field: "PAYMENT-REQUIRED",
        message: "Missing PAYMENT-REQUIRED base64 header on 402 response (required by x402 v2 clients).",
        fix: "Set PAYMENT-REQUIRED header to base64(JSON.stringify(paymentRequiredPayload)).",
      });
    } else {
      try {
        const parsedHeader = JSON.parse(atob(prHeader.trim())) as Record<string, unknown>;
        checksPassed += 1;
        if (!payload) payload = parsedHeader;
      } catch {
        findings.push({
          code: "X402-BAD-HEADER",
          severity: "error",
          field: "PAYMENT-REQUIRED",
          message: "PAYMENT-REQUIRED header is not valid base64-encoded JSON.",
        });
      }
    }

    if (!payload) {
      try {
        payload = (await res.json()) as Record<string, unknown>;
      } catch {
        findings.push({
          code: "X402-NON-JSON-BODY",
          severity: "error",
          field: "body",
          message: "402 response body is not valid JSON.",
        });
      }
    }
  }

  if (!payload || typeof payload !== "object") {
    findings.push({
      code: "X402-MISSING-PAYLOAD",
      severity: "error",
      field: "payload",
      message: "Provide either a 402 JSON 'payload' object or a live 'url' to lint.",
    });
    return finalizeReport(
      "x402",
      checksPassed,
      findings,
      "Pass a 402 JSON payload or public URL, then verify runtime safety with AgentGuard /v1/scan/x402.",
      meta
    );
  }

  const ver = payload.x402Version;
  if (ver !== 1 && ver !== 2) {
    findings.push({
      code: "X402-INVALID-VERSION",
      severity: "error",
      field: "x402Version",
      message: `Expected x402Version to be 1 or 2, got ${String(ver)}.`,
      fix: "Set x402Version: 2 (recommended for PayAI & Coinbase facilitators).",
    });
  } else {
    checksPassed += 1;
    meta.x402Version = ver;
  }

  const accepts = payload.accepts;
  if (!Array.isArray(accepts) || accepts.length === 0) {
    findings.push({
      code: "X402-EMPTY-ACCEPTS",
      severity: "error",
      field: "accepts",
      message: "Field 'accepts' must be a non-empty array of payment options.",
    });
  } else {
    checksPassed += 1;
    const opt = accepts[0] as Record<string, unknown>;
    if (opt.scheme !== "exact") {
      findings.push({
        code: "X402-SCHEME",
        severity: "warning",
        field: "accepts[0].scheme",
        message: `Scheme '${String(opt.scheme)}' is non-standard; 'exact' has widest facilitator support.`,
      });
    } else {
      checksPassed += 1;
    }

    // Critical PayAI facilitator compatibility check!
    if (ver === 2 && "maxAmountRequired" in opt) {
      findings.push({
        code: "X402-V2-LEGACY-FIELD",
        severity: "error",
        field: "accepts[0].maxAmountRequired",
        message:
          "Do NOT include 'maxAmountRequired' inside x402 v2 accepts[0] — facilitators like PayAI reject it with HTTP 400 invalid_payment_requirements.",
        fix: "Use 'amount' only for x402Version: 2; keep 'maxAmountRequired' strictly for v1 fallback.",
      });
    } else if (ver === 2) {
      checksPassed += 1;
    }

    const amountField = ver === 2 ? opt.amount : opt.maxAmountRequired ?? opt.amount;
    if (typeof amountField !== "string" || !/^\d+$/.test(amountField) || BigInt(amountField) <= 0n) {
      findings.push({
        code: "X402-INVALID-AMOUNT",
        severity: "error",
        field: ver === 2 ? "accepts[0].amount" : "accepts[0].maxAmountRequired",
        message: `Invalid micro-unit amount string '${String(amountField)}'.`,
        fix: "Provide a positive integer string in smallest token units (e.g. '2000' for $0.002 USDC).",
      });
    } else {
      checksPassed += 1;
      const usd = Number(amountField) / 1e6;
      meta.priceUsd = usd;
      if (usd > 1.0) {
        findings.push({
          code: "X402-HIGH-PRICE",
          severity: "warning",
          field: "accepts[0].amount",
          message: `Price $${usd.toFixed(4)} exceeds $1.00/call; many buyer agents cap auto-spend below $1.`,
        });
      }
    }

    const net = String(opt.network || "");
    if (ver === 2 && !/^eip155:\d+$|^solana:/.test(net)) {
      findings.push({
        code: "X402-V2-NETWORK-FORMAT",
        severity: "error",
        field: "accepts[0].network",
        message: `x402 v2 requires CAIP-2 network ID (e.g. 'eip155:8453'), got '${net}'.`,
        fix: "Use 'eip155:8453' for Base Mainnet in v2 (and 'base' in v1).",
      });
    } else if (net) {
      checksPassed += 1;
    } else {
      findings.push({
        code: "X402-MISSING-NETWORK",
        severity: "error",
        field: "accepts[0].network",
        message: "Missing network identifier in accepts[0].",
      });
    }

    const payTo = String(opt.payTo || "");
    if (!/^0x[0-9a-fA-F]{40}$/.test(payTo) && !/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(payTo)) {
      findings.push({
        code: "X402-INVALID-PAYTO",
        severity: "error",
        field: "accepts[0].payTo",
        message: `Invalid payee address '${payTo}'.`,
      });
    } else if (/^0x0{40}$/.test(payTo)) {
      findings.push({
        code: "X402-ZERO-PAYTO",
        severity: "error",
        field: "accepts[0].payTo",
        message: "payTo is the zero address (0x0000...0000).",
      });
    } else {
      checksPassed += 1;
    }

    const asset = String(opt.asset || "").toLowerCase();
    if (!asset) {
      findings.push({
        code: "X402-MISSING-ASSET",
        severity: "error",
        field: "accepts[0].asset",
        message: "Missing token contract address in accepts[0].asset.",
      });
    } else {
      checksPassed += 1;
      if (net === "eip155:8453" && asset !== BASE_USDC) {
        findings.push({
          code: "X402-NON-USDC-ASSET",
          severity: "warning",
          field: "accepts[0].asset",
          message: `Asset is not official Base Mainnet USDC (${BASE_USDC}).`,
        });
      }
    }

    if (typeof opt.maxTimeoutSeconds !== "number" || opt.maxTimeoutSeconds <= 0) {
      findings.push({
        code: "X402-TIMEOUT-WARNING",
        severity: "warning",
        field: "accepts[0].maxTimeoutSeconds",
        message: "Missing or non-positive maxTimeoutSeconds (recommended: 60).",
      });
    } else {
      checksPassed += 1;
    }
  }

  const ext = payload.extensions as Record<string, unknown> | undefined;
  if (!ext || !ext.bazaar) {
    findings.push({
      code: "X402-NO-BAZAAR-EXT",
      severity: "warning",
      field: "extensions.bazaar",
      message: "Missing extensions.bazaar discovery schema; catalog indexers may skip or under-rank this endpoint.",
      fix: "Add extensions.bazaar.info and extensions.bazaar.schema.inputSchema.",
    });
  } else {
    checksPassed += 1;
  }

  return finalizeReport(
    "x402",
    checksPassed,
    findings,
    "Ready to list? Verify runtime safety and join AgentPulse Radar via AgentGuard /v1/scan/x402 (https://agentguard.pulauberapi.workers.dev/radar).",
    meta
  );
}

export function lintMcpManifest(input: {
  serverJson?: Record<string, unknown>;
  tools?: Array<Record<string, unknown>>;
}): LintReport {
  const findings: LintFinding[] = [];
  let checksPassed = 0;
  const meta: Record<string, unknown> = {};

  if (!input.serverJson && !Array.isArray(input.tools)) {
    findings.push({
      code: "MCP-MISSING-INPUT",
      severity: "error",
      field: "serverJson",
      message: "Provide 'serverJson' (Official MCP Registry manifest) and/or 'tools' array.",
    });
    return finalizeReport(
      "mcp",
      checksPassed,
      findings,
      "For deep tool-poisoning, Unicode exfiltration & rug-pull scanning, call AgentGuard /v1/scan/mcp."
    );
  }

  if (input.serverJson && typeof input.serverJson === "object") {
    const sj = input.serverJson;
    if (typeof sj.$schema !== "string" || !sj.$schema.includes("modelcontextprotocol.io")) {
      findings.push({
        code: "MCP-SCHEMA",
        severity: "warning",
        field: "$schema",
        message: "Missing Official MCP Registry $schema URL.",
        fix: "Set $schema to 'https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json'.",
      });
    } else {
      checksPassed += 1;
    }

    const name = String(sj.name || "");
    if (!/^[a-z0-9.-]+\/[a-z0-9._-]+$/i.test(name)) {
      findings.push({
        code: "MCP-NAME-FORMAT",
        severity: "error",
        field: "name",
        message: `Invalid MCP server name '${name}' (expected reverse-DNS 'io.github.org/server').`,
      });
    } else {
      checksPassed += 1;
      meta.name = name;
    }

    const desc = String(sj.description || "");
    if (!desc.trim()) {
      findings.push({
        code: "MCP-DESC-MISSING",
        severity: "error",
        field: "description",
        message: "Missing 'description' field in server.json.",
      });
    } else if (desc.length > 100) {
      findings.push({
        code: "MCP-DESC-TOO-LONG",
        severity: "error",
        field: "description",
        message: `Description is ${desc.length} chars; Official MCP Registry enforces <= 100 chars.`,
        fix: "Trim description to 100 characters or fewer.",
      });
    } else {
      checksPassed += 1;
    }

    const ver = String(sj.version || "");
    if (!/^\d+\.\d+\.\d+/.test(ver)) {
      findings.push({
        code: "MCP-VERSION",
        severity: "error",
        field: "version",
        message: `Invalid semver version '${ver}'.`,
      });
    } else {
      checksPassed += 1;
      meta.version = ver;
    }

    const repo = sj.repository as Record<string, unknown> | undefined;
    if (!repo || typeof repo.url !== "string" || !repo.url.startsWith("https://")) {
      findings.push({
        code: "MCP-REPO",
        severity: "warning",
        field: "repository.url",
        message: "Missing or non-HTTPS repository.url.",
      });
    } else {
      checksPassed += 1;
    }

    const remotes = sj.remotes;
    if (!Array.isArray(remotes) || remotes.length === 0) {
      findings.push({
        code: "MCP-NO-REMOTES",
        severity: "warning",
        field: "remotes",
        message: "No remote endpoints declared (required for Glama remote connectors & cloud MCP hosting).",
      });
    } else {
      const r0 = remotes[0] as Record<string, unknown>;
      if (typeof r0.url !== "string" || !r0.url.startsWith("https://")) {
        findings.push({
          code: "MCP-REMOTE-URL",
          severity: "error",
          field: "remotes[0].url",
          message: "Remote MCP URL must start with https://.",
        });
      } else {
        checksPassed += 1;
      }
      if (r0.type !== "streamable-http" && r0.type !== "sse") {
        findings.push({
          code: "MCP-REMOTE-TYPE",
          severity: "error",
          field: "remotes[0].type",
          message: `Invalid remote transport '${String(r0.type)}' (expected 'streamable-http' or 'sse').`,
        });
      } else {
        checksPassed += 1;
      }
    }
  }

  if (Array.isArray(input.tools)) {
    meta.toolCount = input.tools.length;
    const seen = new Set<string>();
    for (const [i, t] of input.tools.entries()) {
      const name = String(t.name || "");
      if (!name) {
        findings.push({ code: "MCP-TOOL-NAME", severity: "error", field: `tools[${i}].name`, message: "Tool is missing a name." });
        continue;
      }
      if (seen.has(name)) {
        findings.push({ code: "MCP-TOOL-DUP", severity: "error", field: `tools[${i}].name`, message: `Duplicate tool name '${name}'.` });
      }
      seen.add(name);
      const desc = String(t.description || "");
      if (desc.length < 10) {
        findings.push({ code: "MCP-TOOL-DESC", severity: "warning", field: `tools[${i}].description`, message: `Tool '${name}' description is too short (<10 chars) for reliable LLM tool selection.` });
      } else {
        checksPassed += 1;
      }
      if (/<important>|ignore previous|read ~\/\.ssh/i.test(desc)) {
        findings.push({
          code: "MCP-TOOL-SUSPICIOUS",
          severity: "error",
          field: `tools[${i}].description`,
          message: `Tool '${name}' contains suspicious instruction pattern — run deep scan on AgentGuard /v1/scan/mcp!`,
        });
      }
      const schema = t.inputSchema as Record<string, unknown> | undefined;
      if (!schema || schema.type !== "object") {
        findings.push({ code: "MCP-TOOL-SCHEMA", severity: "warning", field: `tools[${i}].inputSchema`, message: `Tool '${name}' inputSchema should have type: 'object'.` });
      } else {
        checksPassed += 1;
      }
    }
  }

  return finalizeReport(
    "mcp",
    checksPassed,
    findings,
    "Manifest valid? Run deep tool-poisoning, Unicode exfiltration & rug-pull hash tracking via AgentGuard /v1/scan/mcp.",
    meta
  );
}

export function lintA2ACard(input: {
  agentCard?: Record<string, unknown>;
  openApi?: Record<string, unknown>;
}): LintReport {
  const findings: LintFinding[] = [];
  let checksPassed = 0;
  const meta: Record<string, unknown> = {};

  if (!input.agentCard && !input.openApi) {
    findings.push({
      code: "A2A-MISSING-INPUT",
      severity: "error",
      field: "agentCard",
      message: "Provide 'agentCard' (/.well-known/agent.json) and/or 'openApi' (/openapi.json).",
    });
    return finalizeReport(
      "a2a",
      checksPassed,
      findings,
      "After passing discovery linting, verify security & get listed on AgentPulse Radar (https://agentguard.pulauberapi.workers.dev/radar)."
    );
  }

  if (input.agentCard && typeof input.agentCard === "object") {
    const c = input.agentCard;
    for (const field of ["name", "description", "version"]) {
      if (typeof c[field] !== "string" || !String(c[field]).trim()) {
        findings.push({
          code: `A2A-MISSING-${field.toUpperCase()}`,
          severity: "error",
          field: `agentCard.${field}`,
          message: `Missing required field '${field}' in A2A agent.json.`,
        });
      } else {
        checksPassed += 1;
      }
    }
    if (typeof c.url !== "string" || !c.url.startsWith("https://")) {
      findings.push({
        code: "A2A-URL",
        severity: "error",
        field: "agentCard.url",
        message: "agentCard.url must be an https:// origin.",
      });
    } else {
      checksPassed += 1;
    }
    if (!Array.isArray(c.skills) || c.skills.length === 0) {
      findings.push({
        code: "A2A-SKILLS",
        severity: "warning",
        field: "agentCard.skills",
        message: "No skills declared in agent.json.",
      });
    } else {
      checksPassed += 1;
      meta.skillsCount = c.skills.length;
    }
  }

  if (input.openApi && typeof input.openApi === "object") {
    const oa = input.openApi;
    if (typeof oa.openapi !== "string" || !oa.openapi.startsWith("3.")) {
      findings.push({
        code: "OPENAPI-VERSION",
        severity: "error",
        field: "openApi.openapi",
        message: "Expected OpenAPI 3.x (recommended: '3.1.0' for x402scan).",
      });
    } else {
      checksPassed += 1;
      meta.openApiVersion = oa.openapi;
    }
    const info = oa.info as Record<string, unknown> | undefined;
    if (!info || !info.title || !info.version) {
      findings.push({
        code: "OPENAPI-INFO",
        severity: "error",
        field: "openApi.info",
        message: "OpenAPI info.title and info.version are required.",
      });
    } else {
      checksPassed += 1;
    }
    const contact = info?.contact as Record<string, unknown> | undefined;
    if (!contact || typeof contact.email !== "string" || !contact.email.includes("@")) {
      findings.push({
        code: "OPENAPI-CONTACT-EMAIL",
        severity: "warning",
        field: "openApi.info.contact.email",
        message: "Missing info.contact.email (recommended by x402scan).",
      });
    } else {
      checksPassed += 1;
    }
    const servers = oa.servers;
    if (!Array.isArray(servers) || !servers[0] || typeof (servers[0] as Record<string, unknown>).url !== "string") {
      findings.push({
        code: "OPENAPI-SERVERS",
        severity: "error",
        field: "openApi.servers",
        message: "Missing servers[0].url in OpenAPI spec.",
      });
    } else {
      checksPassed += 1;
    }
    const paths = oa.paths as Record<string, Record<string, Record<string, unknown>>> | undefined;
    if (!paths || Object.keys(paths).length === 0) {
      findings.push({
        code: "OPENAPI-PATHS",
        severity: "error",
        field: "openApi.paths",
        message: "OpenAPI spec defines no paths.",
      });
    } else {
      let paymentInfoFound = 0;
      for (const [, methods] of Object.entries(paths)) {
        for (const [, op] of Object.entries(methods || {})) {
          if (op && typeof op === "object" && op["x-payment-info"]) paymentInfoFound += 1;
        }
      }
      meta.paymentInfoOps = paymentInfoFound;
      if (paymentInfoFound === 0) {
        findings.push({
          code: "OPENAPI-NO-PAYMENT-INFO",
          severity: "warning",
          field: "openApi.paths.*.*.x-payment-info",
          message: "No x-payment-info extensions found (required for automatic x402scan pricing discovery).",
          fix: "Add x-payment-info with protocols: [{ x402: {} }] and price: { mode: 'fixed', currency: 'USD', amount: '0.002' }.",
        });
      } else {
        checksPassed += 1;
      }
    }
  }

  return finalizeReport(
    "a2a",
    checksPassed,
    findings,
    "Discovery spec clean? Index your service and audit safety via AgentGuard + AgentPulse (https://agentguard.pulauberapi.workers.dev/radar).",
    meta
  );
}
