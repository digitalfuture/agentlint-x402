export interface D1PreparedStatementLike {
  bind(...values: unknown[]): D1PreparedStatementLike;
  first<T = unknown>(): Promise<T | null>;
  all<T = unknown>(): Promise<{ results: T[] }>;
  run(): Promise<{ success: boolean; meta?: { changes?: number } }>;
}

export interface D1DatabaseLike {
  prepare(query: string): D1PreparedStatementLike;
}

export interface Env {
  DB?: D1DatabaseLike;
  BILLING_DB?: D1DatabaseLike;
  APP_NAME?: string;
  APP_VERSION?: string;
  X402_NETWORK?: string;
  X402_ASSET?: string;
  X402_FACILITATOR_URL?: string;
  X402_FACILITATOR_AUTH?: string;
  CDP_API_KEY_ID?: string;
  CDP_API_KEY_SECRET?: string;
  PAY_TO_ADDRESS?: string;
  SOLANA_PAY_TO_ADDRESS?: string;
  SOLANA_FEE_PAYER?: string;
  X402_ENABLED?: string;
  BASE_RPC_URL?: string;
}

export type LintSeverity = "error" | "warning" | "info";

export interface LintFinding {
  code: string;
  severity: LintSeverity;
  field: string;
  message: string;
  fix?: string;
}

export interface LintReport {
  spec: "x402" | "mcp" | "a2a";
  pass: boolean;
  score: number;
  grade: "A" | "B" | "C" | "D" | "F";
  checksPassed: number;
  errorsCount: number;
  warningsCount: number;
  findings: LintFinding[];
  metadata?: Record<string, unknown>;
  nextStep: {
    securityScan: string;
    radarDirectory: string;
    recommendation: string;
  };
  lintedAt: string;
}
