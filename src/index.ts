export { scanPath, scanTarget, isGitHubUrl, redact, VERSION } from "./scanner.js";
export { toMarkdownReport, toJsonReport, toHtmlReport, toTerminalReport } from "./report.js";
export { LINE_RULES, RISKY_DEPS, RULE_CATALOG } from "./rules.js";
export { SECRET_PATTERNS } from "./secrets.js";
export { DEFAULT_CONFIG, validateConfig, loadConfig } from "./config.js";
export { analyzeAst } from "./ast.js";
export { parseDependencies } from "./deps.js";
export type {
  Confidence, Finding, ScanOptions, ScanResult, ScannerConfig, Severity,
  CustomSecretPattern, Suppression,
} from "./types.js";
