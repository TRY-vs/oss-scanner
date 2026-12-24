import { SEVERITY_AR, type ScanResult, type Severity } from "./types.js";

const SEVERITY_ICON: Record<Severity, string> = {
  critical: "🔴",
  high: "🟠",
  medium: "🟡",
  low: "🔵",
  info: "⚪",
};

const ORDER: Severity[] = ["critical", "high", "medium", "low", "info"];

export function toMarkdownReport(result: ScanResult): string {
  const lines: string[] = [];
  lines.push("# 🛡️ تقرير فحص الأمان — OSS Scanner");
  lines.push("");
  lines.push(`- **الهدف:** \`${result.target}\``);
  lines.push(`- **وقت الفحص:** ${result.scannedAt}`);
  lines.push(`- **ملفات اتفحصت:** ${result.filesScanned}`);
  lines.push(`- **النتيجة:** ${result.score}/100 — ${result.grade}`);
  lines.push("");
  lines.push("## الملخص");
  lines.push("");
  lines.push("| الخطورة | العدد |");
  lines.push("|---|---|");
  for (const sev of ORDER) {
    lines.push(`| ${SEVERITY_ICON[sev]} ${SEVERITY_AR[sev]} | ${result.summary[sev]} |`);
  }
  lines.push("");

  if (result.warnings.length > 0) {
    lines.push("## تنبيهات الفحص");
    lines.push("");
    for (const w of result.warnings) lines.push(`- ${w}`);
    lines.push("");
  }

  if (result.findings.length === 0) {
    lines.push("## النتائج");
    lines.push("");
    lines.push("✅ مفيش مشاكل لقيناها بالقواعد الحالية. ده مش ضمان أمان كامل، لكنه بداية كويسة.");
    lines.push("");
    return lines.join("\n");
  }

  lines.push("## النتائج");
  for (const sev of ORDER) {
    const group = result.findings.filter((f) => f.severity === sev);
    if (group.length === 0) continue;
    lines.push("");
    lines.push(`### ${SEVERITY_ICON[sev]} ${SEVERITY_AR[sev]} (${group.length})`);
    for (const f of group) {
      const loc = f.line ? `${f.file}:${f.line}` : f.file;
      lines.push("");
      lines.push(`#### ${f.title}`);
      lines.push(`- **المكان:** \`${loc}\` — قاعدة \`${f.ruleId}\``);
      lines.push(`- **المشكلة:** ${f.message}`);
      if (f.snippet) lines.push(`- **السطر:** \`${f.snippet.replace(/`/g, "'")}\``);
      lines.push(`- **الإصلاح:** ${f.fix}`);
    }
  }
  lines.push("");
  lines.push("---");
  lines.push("-# OSS Scanner — فحص قواعد سريع، مش بديل عن مراجعة أمان كاملة.");
  lines.push("");
  return lines.join("\n");
}

export function toJsonReport(result: ScanResult): string {
  return JSON.stringify(result, null, 2);
}
