export type Severity = "critical" | "high" | "medium" | "low" | "info";

export const SEVERITY_ORDER: Record<Severity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  info: 0,
};

export const SEVERITY_AR: Record<Severity, string> = {
  critical: "حرج",
  high: "عالي",
  medium: "متوسط",
  low: "منخفض",
  info: "معلومة",
};

export interface Finding {
  ruleId: string;
  severity: Severity;
  title: string;
  /** Path relative to the scanned project root (POSIX separators). */
  file: string;
  /** 1-based line number, when the finding is tied to a line. */
  line?: number;
  message: string;
  fix: string;
  /** Redacted source line. Secrets are never included verbatim. */
  snippet?: string;
}

export interface ScanResult {
  target: string;
  scannedAt: string;
  filesScanned: number;
  findings: Finding[];
  summary: Record<Severity, number>;
  /** 0-100, higher is safer. */
  score: number;
  grade: string;
  warnings: string[];
}

export interface ScannerConfig {
  ignore: string[];
  disabledRules: string[];
}
