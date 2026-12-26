export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type Confidence = "confirmed" | "high" | "medium" | "low";

export const SEVERITY_ORDER: Record<Severity, number> = {
  critical: 4, high: 3, medium: 2, low: 1, info: 0,
};
export const SEVERITY_AR: Record<Severity, string> = {
  critical: "حرج", high: "عالي", medium: "متوسط", low: "منخفض", info: "معلومة",
};
export const CONFIDENCE_AR: Record<Confidence, string> = {
  confirmed: "مؤكدة", high: "عالية", medium: "متوسطة", low: "منخفضة",
};

export interface Finding {
  id: string;
  ruleId: string;
  severity: Severity;
  confidence: Confidence;
  category: string;
  title: string;
  /** Path relative to the scanned project root (POSIX separators). */
  file: string;
  line?: number;
  column?: number;
  message: string;
  impact?: string;
  fix: string;
  /** Redacted source line. Secrets are never included verbatim. */
  snippet?: string;
  cwe?: string;
  cvss?: number;
  references?: string[];
}

export interface ScanResult {
  target: string;
  scannedAt: string;
  durationMs: number;
  filesScanned: number;
  filesDiscovered: number;
  incomplete: boolean;
  findings: Finding[];
  summary: Record<Severity, number>;
  /** 0-100, higher is safer. Not a guarantee of security. */
  score: number;
  grade: string;
  scoreBreakdown: string[];
  warnings: string[];
}

export interface CustomSecretPattern {
  id: string;
  pattern: string;
  severity?: Severity;
  title?: string;
}
export interface Suppression {
  ruleId: string;
  file: string;
  line?: number;
  reason?: string;
}
export interface ScannerConfig {
  ignore: string[];
  disabledRules: string[];
  severityOverrides: Record<string, Severity>;
  customSecretPatterns: CustomSecretPattern[];
  suppressions: Suppression[];
  limits: { maxFiles: number; maxFileBytes: number };
  report: { format?: "terminal" | "json" | "markdown" | "html" };
  dependencyAudit: { online: boolean };
  offline: boolean;
}

export interface ScanOptions {
  /**
   * The scanned tree is untrusted (e.g. a third-party repo being gated):
   * ignore its .oss-scanner.json, .gitignore exclusions and inline
   * oss-scanner-ignore directives, so the repo cannot hide its own findings.
   */
  untrusted?: boolean;
  /** Query OSV.dev for dependency vulnerabilities. Default false in the library; the CLI enables it unless --offline. */
  online?: boolean;
  config?: Partial<ScannerConfig>;
  configPath?: string;
  maxFiles?: number;
  maxFileBytes?: number;
  signal?: AbortSignal;
  onProgress?: (done: number, total: number, file: string) => void;
  fetchImpl?: typeof fetch;
}
