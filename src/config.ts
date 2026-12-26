import { readFile } from "node:fs/promises";
import path from "node:path";
import type { ScannerConfig, Severity } from "./types.js";

export const DEFAULT_CONFIG: ScannerConfig = {
  ignore: [],
  disabledRules: [],
  severityOverrides: {},
  customSecretPatterns: [],
  suppressions: [],
  limits: { maxFiles: 5000, maxFileBytes: 512 * 1024 },
  report: {},
  dependencyAudit: { online: false },
  offline: false,
};

const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];
const KNOWN_KEYS = new Set(Object.keys(DEFAULT_CONFIG));

export interface LoadedConfig {
  config: ScannerConfig;
  warnings: string[];
}

function strArray(v: unknown, name: string, warnings: string[]): string[] {
  if (v === undefined) return [];
  if (!Array.isArray(v) || v.some((x) => typeof x !== "string")) {
    warnings.push(`إعداد ${name} لازم يكون قائمة نصوص — تم تجاهله.`);
    return [];
  }
  return v as string[];
}

/** Validate + normalize a parsed config object. Throws only on unusable custom patterns. */
export function validateConfig(raw: unknown): LoadedConfig {
  const warnings: string[] = [];
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
    return { config: structuredClone(DEFAULT_CONFIG), warnings: ["ملف الإعدادات مش كائن JSON صالح — استخدمنا الافتراضي."] };
  }
  const o = raw as Record<string, unknown>;
  for (const k of Object.keys(o)) {
    if (!KNOWN_KEYS.has(k)) warnings.push(`إعداد غير معروف في .oss-scanner.json: ${k} (تم تجاهله)`);
  }
  const cfg = structuredClone(DEFAULT_CONFIG);
  cfg.ignore = strArray(o.ignore, "ignore", warnings);
  cfg.disabledRules = strArray(o.disabledRules, "disabledRules", warnings);

  if (o.severityOverrides && typeof o.severityOverrides === "object") {
    for (const [k, v] of Object.entries(o.severityOverrides as Record<string, unknown>)) {
      if (SEVERITIES.includes(v as Severity)) cfg.severityOverrides[k] = v as Severity;
      else warnings.push(`severityOverrides.${k} قيمة غير صالحة: ${String(v)}`);
    }
  }
  if (Array.isArray(o.customSecretPatterns)) {
    for (const p of o.customSecretPatterns as Record<string, unknown>[]) {
      if (typeof p?.id !== "string" || typeof p?.pattern !== "string") {
        warnings.push("customSecretPatterns: كل عنصر محتاج id و pattern نصيين — تم تخطي عنصر.");
        continue;
      }
      try {
        new RegExp(p.pattern);
      } catch {
        throw new Error(`customSecretPatterns.${p.id}: تعبير نمطي غير صالح`);
      }
      cfg.customSecretPatterns.push({
        id: p.id,
        pattern: p.pattern,
        severity: SEVERITIES.includes(p.severity as Severity) ? (p.severity as Severity) : "critical",
        title: typeof p.title === "string" ? p.title : undefined,
      });
    }
  }
  if (Array.isArray(o.suppressions)) {
    for (const s of o.suppressions as Record<string, unknown>[]) {
      if (typeof s?.ruleId === "string" && typeof s?.file === "string") {
        cfg.suppressions.push({
          ruleId: s.ruleId, file: s.file,
          line: typeof s.line === "number" ? s.line : undefined,
          reason: typeof s.reason === "string" ? s.reason : undefined,
        });
      } else warnings.push("suppressions: كل عنصر محتاج ruleId و file — تم تخطي عنصر.");
    }
  }
  if (o.limits && typeof o.limits === "object") {
    const l = o.limits as Record<string, unknown>;
    if (typeof l.maxFiles === "number" && l.maxFiles > 0) cfg.limits.maxFiles = Math.floor(l.maxFiles);
    if (typeof l.maxFileBytes === "number" && l.maxFileBytes > 0) cfg.limits.maxFileBytes = Math.floor(l.maxFileBytes);
  }
  if (o.report && typeof o.report === "object") {
    const f = (o.report as Record<string, unknown>).format;
    if (f === "terminal" || f === "json" || f === "markdown" || f === "html") cfg.report.format = f;
    else if (f !== undefined) warnings.push(`report.format غير صالح: ${String(f)}`);
  }
  if (o.dependencyAudit && typeof o.dependencyAudit === "object") {
    cfg.dependencyAudit.online = (o.dependencyAudit as Record<string, unknown>).online === true;
  }
  cfg.offline = o.offline === true;
  return { config: cfg, warnings };
}

export async function loadConfig(root: string, configPath?: string): Promise<LoadedConfig> {
  const file = configPath ? path.resolve(configPath) : path.join(root, ".oss-scanner.json");
  let raw: string;
  try {
    raw = await readFile(file, "utf8");
  } catch {
    if (configPath) throw new Error(`ملف الإعدادات مش موجود: ${configPath}`);
    return { config: structuredClone(DEFAULT_CONFIG), warnings: [] };
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return { config: structuredClone(DEFAULT_CONFIG), warnings: [".oss-scanner.json مش JSON صالح — استخدمنا الإعدادات الافتراضية."] };
  }
  return validateConfig(parsed);
}

export function mergeConfig(base: ScannerConfig, override?: Partial<ScannerConfig>): ScannerConfig {
  if (!override) return base;
  return {
    ...base, ...override,
    limits: { ...base.limits, ...(override.limits ?? {}) },
    report: { ...base.report, ...(override.report ?? {}) },
    dependencyAudit: { ...base.dependencyAudit, ...(override.dependencyAudit ?? {}) },
  };
}

export const INIT_CONFIG = `{
  "ignore": ["test/fixtures/**", "examples/**"],
  "disabledRules": [],
  "severityOverrides": {},
  "customSecretPatterns": [],
  "suppressions": [],
  "limits": { "maxFiles": 5000, "maxFileBytes": 524288 },
  "report": { "format": "markdown" },
  "dependencyAudit": { "online": false },
  "offline": false
}
`;
