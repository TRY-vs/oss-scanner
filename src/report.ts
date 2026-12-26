import { CONFIDENCE_AR, SEVERITY_AR, type ScanResult, type Severity } from "./types.js";

const ICON: Record<Severity, string> = { critical: "🔴", high: "🟠", medium: "🟡", low: "🔵", info: "⚪" };
const ORDER: Severity[] = ["critical", "high", "medium", "low", "info"];
const loc = (f: ScanResult["findings"][number]) =>
  f.line ? `${f.file}:${f.line}${f.column ? `:${f.column}` : ""}` : f.file;

export function toJsonReport(result: ScanResult): string {
  return JSON.stringify(result, null, 2);
}

export function toMarkdownReport(result: ScanResult): string {
  const lines: string[] = [
    "# 🛡️ تقرير فحص الأمان — OSS Scanner", "",
    `- **الهدف:** \`${result.target}\``,
    `- **وقت الفحص:** ${result.scannedAt} (${result.durationMs}ms)`,
    `- **ملفات اتفحصت:** ${result.filesScanned} من ${result.filesDiscovered}${result.incomplete ? " — ⚠️ الفحص غير مكتمل" : ""}`,
    `- **النتيجة:** ${result.score}/100 — ${result.grade}`,
    "- النتيجة مؤشر أولي، مش ضمان أمان.", "",
    "## الملخص", "", "| الخطورة | العدد |", "|---|---|",
    ...ORDER.map((sev) => `| ${ICON[sev]} ${SEVERITY_AR[sev]} | ${result.summary[sev]} |`),
    "",
  ];
  if (result.scoreBreakdown.length) {
    lines.push("**خصومات النتيجة:** " + result.scoreBreakdown.join(" · "), "");
  }
  if (result.warnings.length) {
    lines.push("## تنبيهات الفحص", "", ...result.warnings.map((w) => `- ${w}`), "");
  }
  lines.push("## النتائج", "");
  if (result.findings.length === 0) {
    lines.push("✅ مفيش مشاكل لقيناها بالقواعد الحالية. ده مش ضمان أمان كامل، لكنه بداية كويسة.", "");
    return lines.join("\n");
  }
  for (const sev of ORDER) {
    const group = result.findings.filter((f) => f.severity === sev);
    if (!group.length) continue;
    lines.push(`### ${ICON[sev]} ${SEVERITY_AR[sev]} (${group.length})`, "");
    for (const f of group) {
      lines.push(
        `#### ${f.title}`,
        `- **المكان:** \`${loc(f)}\` — قاعدة \`${f.ruleId}\` · ثقة: ${CONFIDENCE_AR[f.confidence]}${f.cwe ? ` · ${f.cwe}` : ""}`,
        `- **المشكلة:** ${f.message}`,
      );
      if (f.impact) lines.push(`- **الأثر:** ${f.impact}`);
      if (f.snippet) lines.push(`- **السطر:** \`${f.snippet.replace(/`/g, "'")}\``);
      lines.push(`- **الإصلاح:** ${f.fix}`);
      if (f.references?.length) lines.push(`- **مراجع:** ${f.references.join(" · ")}`);
      lines.push("");
    }
  }
  lines.push("---", "-# OSS Scanner V2 — فحص آلي، مش بديل عن مراجعة أمان كاملة.", "");
  return lines.join("\n");
}

export function toTerminalReport(result: ScanResult, opts: { color?: boolean } = {}): string {
  const color = opts.color ?? (process.stdout.isTTY && !process.env.NO_COLOR);
  const c = (code: string, s: string) => (color ? `\x1b[${code}m${s}\x1b[0m` : s);
  const sevColor: Record<Severity, string> = { critical: "31;1", high: "31", medium: "33", low: "34", info: "37" };
  const lines: string[] = [
    c("1", "🛡️ OSS Scanner V2 — تقرير فحص الأمان"),
    `الهدف: ${result.target}`,
    `ملفات: ${result.filesScanned}/${result.filesDiscovered} · المدة: ${result.durationMs}ms${result.incomplete ? c("33", " · ⚠️ غير مكتمل") : ""}`,
    `النتيجة: ${c(result.score >= 75 ? "32;1" : result.score >= 50 ? "33;1" : "31;1", `${result.score}/100`)} — ${result.grade}`,
    ORDER.map((sev) => `${ICON[sev]} ${SEVERITY_AR[sev]}: ${result.summary[sev]}`).join(" · "),
    "",
  ];
  for (const w of result.warnings) lines.push(c("33", `⚠️ ${w}`));
  if (result.warnings.length) lines.push("");
  if (result.findings.length === 0) {
    lines.push(c("32", "✅ مفيش مشاكل لقيناها بالقواعد الحالية. ده مش ضمان أمان كامل."));
    return lines.join("\n");
  }
  const top = result.findings.slice(0, 20);
  for (const f of top) {
    lines.push(
      `${ICON[f.severity]} ${c(sevColor[f.severity], `[${SEVERITY_AR[f.severity]}]`)} ${f.title} — ${loc(f)} (${f.ruleId}، ثقة ${CONFIDENCE_AR[f.confidence]})`,
      `   ${f.message}`,
      `   الإصلاح: ${f.fix}`,
    );
  }
  if (result.findings.length > top.length) {
    lines.push("", `… و${result.findings.length - top.length} نتيجة تانية. استخدم --format markdown أو html للتقرير الكامل.`);
  }
  if (result.scoreBreakdown.length) lines.push("", `خصومات: ${result.scoreBreakdown.join(" · ")}`);
  return lines.join("\n");
}

const esc = (s: string) =>
  s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");

export function toHtmlReport(result: ScanResult): string {
  const sevColor: Record<Severity, string> = {
    critical: "#f85149", high: "#db6d28", medium: "#d29922", low: "#58a6ff", info: "#8b949e",
  };
  const total = Math.max(1, result.findings.length);
  const bar = ORDER.map((sev) =>
    result.summary[sev]
      ? `<div style="background:${sevColor[sev]};width:${(result.summary[sev] / total) * 100}%" title="${SEVERITY_AR[sev]}: ${result.summary[sev]}"></div>`
      : "",
  ).join("");
  const cards = ORDER.map((sev) =>
    `<div class="card"><div class="num" style="color:${sevColor[sev]}">${result.summary[sev]}</div><div>${ICON[sev]} ${SEVERITY_AR[sev]}</div></div>`,
  ).join("");
  const findings = result.findings.map((f) => `
    <article class="finding" style="border-inline-start:4px solid ${sevColor[f.severity]}">
      <h3>${ICON[f.severity]} ${esc(f.title)}</h3>
      <p class="meta"><code>${esc(loc(f))}</code> · <code>${esc(f.ruleId)}</code> · ثقة: ${CONFIDENCE_AR[f.confidence]}${f.cwe ? ` · ${esc(f.cwe)}` : ""} · <code>${esc(f.id)}</code></p>
      <p>${esc(f.message)}</p>
      ${f.impact ? `<p><strong>الأثر:</strong> ${esc(f.impact)}</p>` : ""}
      ${f.snippet ? `<pre>${esc(f.snippet)}</pre>` : ""}
      <p><strong>الإصلاح:</strong> ${esc(f.fix)}</p>
      ${f.references?.length ? `<p class="meta">${f.references.map((r) => `<a href="${esc(r)}">${esc(r)}</a>`).join(" · ")}</p>` : ""}
    </article>`).join("");
  return `<!DOCTYPE html>
<html lang="ar" dir="rtl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>تقرير OSS Scanner — ${esc(result.target)}</title>
<style>
body{font-family:system-ui,-apple-system,"Segoe UI",Tahoma,sans-serif;background:#0d1117;color:#e6edf3;margin:0;padding:24px;line-height:1.7}
main{max-width:900px;margin:auto}h1{font-size:1.6rem}.meta{color:#8b949e;font-size:.9rem}
.cards{display:flex;gap:12px;flex-wrap:wrap;margin:16px 0}
.card{background:#161b22;border:1px solid #30363d;border-radius:12px;padding:14px 20px;text-align:center;min-width:90px}
.num{font-size:1.8rem;font-weight:700}.score{font-size:2.4rem;font-weight:800}
.bar{display:flex;height:14px;border-radius:7px;overflow:hidden;background:#21262d;margin:12px 0}
.finding{background:#161b22;border:1px solid #30363d;border-radius:12px;padding:16px 20px;margin:12px 0}
pre{background:#0d1117;border:1px solid #30363d;border-radius:8px;padding:10px;overflow:auto;direction:ltr;text-align:left}
code{direction:ltr;unicode-bidi:embed}a{color:#58a6ff}.warn{color:#d29922}
</style></head><body><main>
<h1>🛡️ تقرير فحص الأمان — OSS Scanner V2</h1>
<p class="meta">الهدف: <code>${esc(result.target)}</code> · ${esc(result.scannedAt)} · ${result.durationMs}ms ·
ملفات ${result.filesScanned}/${result.filesDiscovered}${result.incomplete ? " · ⚠️ الفحص غير مكتمل" : ""}</p>
<p><span class="score">${result.score}/100</span> — ${esc(result.grade)}<br>
<span class="meta">النتيجة مؤشر أولي، مش ضمان أمان. ${esc(result.scoreBreakdown.join(" · "))}</span></p>
<div class="cards">${cards}</div><div class="bar">${bar}</div>
${result.warnings.map((w) => `<p class="warn">⚠️ ${esc(w)}</p>`).join("")}
${result.findings.length ? findings : "<p>✅ مفيش مشاكل لقيناها بالقواعد الحالية. ده مش ضمان أمان كامل.</p>"}
<footer class="meta">OSS Scanner V2 — فحص آلي، مش بديل عن مراجعة أمان كاملة.</footer>
</main></body></html>`;
}
