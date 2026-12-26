#!/usr/bin/env node
import { writeFile } from "node:fs/promises";
import { existsSync } from "node:fs";
import path from "node:path";
import { INIT_CONFIG } from "./config.js";
import { RULE_CATALOG } from "./rules.js";
import { toHtmlReport, toJsonReport, toMarkdownReport, toTerminalReport } from "./report.js";
import { scanTarget, VERSION } from "./scanner.js";
import { SEVERITY_AR, SEVERITY_ORDER, type Severity } from "./types.js";

const HELP = `OSS Scanner V2 — فحص أمان لمشاريع JS/TS وبوتات Discord

الاستخدام:
  oss-scanner scan <مسار-المشروع | رابط-GitHub> [خيارات]
  oss-scanner rules            قائمة القواعد
  oss-scanner init [--force]   إنشاء .oss-scanner.json
  oss-scanner version

خيارات scan:
  --format <terminal|json|markdown|html>   صيغة التقرير (الافتراضي terminal)
  --json                       اختصار لـ --format json
  --output <ملف>               اكتب التقرير في ملف (--out كمان شغال)
  --severity <مستوى>           اعرض النتائج بالمستوى ده أو أعلى بس
  --fail-on <مستوى|none>       كود خروج 1 لو فيه نتيجة بالمستوى ده أو أعلى (الافتراضي critical)
  --offline                    من غير استعلام OSV عن ثغرات الاعتماديات
  --online                     فعّل استعلام OSV (الافتراضي في CLI)
  --config <ملف>               ملف إعدادات بديل
  --max-files <رقم>            حد عدد الملفات
  --help

أمثلة:
  oss-scanner scan ./my-bot
  oss-scanner scan https://github.com/owner/repo --format html --output report.html
  oss-scanner scan . --fail-on high --offline

أكواد الخروج: 0 نضيف حسب --fail-on · 1 نتائج عند الحد أو أعلى · 2 خطأ في الفحص نفسه
`;

type Format = "terminal" | "json" | "markdown" | "html";
interface Options {
  target: string; format: Format; out?: string;
  severity?: Severity; failOn: Severity | "none";
  online: boolean; configPath?: string; maxFiles?: number;
}
const SEVERITIES = ["critical", "high", "medium", "low", "info"];

function parseScanArgs(args: string[]): Options {
  const opts: Options = { target: ".", format: "terminal", failOn: "critical", online: true };
  let targetSet = false;
  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    const next = () => {
      const v = args[++i];
      if (v === undefined) throw new Error(`الخيار ${arg} محتاج قيمة`);
      return v;
    };
    if (arg === "--json") opts.format = "json";
    else if (arg === "--format") {
      const v = next();
      if (!["terminal", "json", "markdown", "html"].includes(v)) throw new Error(`--format غير صالح: ${v}`);
      opts.format = v as Format;
    } else if (arg === "--output" || arg === "--out") opts.out = next();
    else if (arg === "--severity") {
      const v = next();
      if (!SEVERITIES.includes(v)) throw new Error(`--severity غير صالح: ${v}`);
      opts.severity = v as Severity;
    } else if (arg === "--fail-on") {
      const v = next();
      if (![...SEVERITIES, "none"].includes(v)) throw new Error(`--fail-on غير صالح: ${v}`);
      opts.failOn = v as Options["failOn"];
    } else if (arg === "--offline") opts.online = false;
    else if (arg === "--online") opts.online = true;
    else if (arg === "--config") opts.configPath = next();
    else if (arg === "--max-files") {
      const v = Number(next());
      if (!Number.isInteger(v) || v <= 0) throw new Error("--max-files لازم رقم صحيح موجب");
      opts.maxFiles = v;
    } else if (arg.startsWith("--")) throw new Error(`خيار غير معروف: ${arg}\n\n${HELP}`);
    else if (!targetSet) { opts.target = arg; targetSet = true; }
    else throw new Error(`وسيط زيادة: ${arg}`);
  }
  return opts;
}

async function main(): Promise<void> {
  const argv = process.argv.slice(2);
  const cmd = argv[0];
  if (!cmd || cmd === "--help" || cmd === "-h" || cmd === "help") { console.log(HELP); return; }
  if (cmd === "version" || cmd === "--version" || cmd === "-v") { console.log(`oss-scanner ${VERSION}`); return; }
  if (cmd === "rules") {
    for (const r of RULE_CATALOG) {
      console.log(`${r.id.padEnd(38)} ${SEVERITY_AR[r.severity].padEnd(8)} [${r.category}] ${r.title}`);
    }
    console.log(`\n${RULE_CATALOG.length} قاعدة. عطّل أي قاعدة من .oss-scanner.json عبر disabledRules.`);
    return;
  }
  if (cmd === "init") {
    const force = argv.includes("--force");
    const dir = argv.find((a) => !a.startsWith("--") && a !== "init") ?? ".";
    const file = path.join(dir, ".oss-scanner.json");
    if (existsSync(file) && !force) {
      console.error(`${file} موجود أصلًا — استخدم --force للكتابة فوقه.`);
      process.exitCode = 2;
      return;
    }
    await writeFile(file, INIT_CONFIG, "utf8"); // oss-scanner-ignore: path-traversal — CLI user explicitly chooses the init path
    console.log(`اتعمل ${file} — عدّل ignore/disabledRules حسب مشروعك.`);
    return;
  }

  const scanArgs = cmd === "scan" ? argv.slice(1) : argv;
  if (scanArgs.includes("--help") || scanArgs.includes("-h")) { console.log(HELP); return; }
  const opts = parseScanArgs(scanArgs);

  const controller = new AbortController();
  const onSigint = () => controller.abort();
  process.on("SIGINT", onSigint);
  const showProgress = process.stderr.isTTY && opts.format === "terminal" && !opts.out;
  try {
    const result = await scanTarget(opts.target, {
      online: opts.online,
      configPath: opts.configPath,
      maxFiles: opts.maxFiles,
      signal: controller.signal,
      onProgress: showProgress
        ? (done, total, file) => process.stderr.write(`\rبفحص ${done}/${total} ${file.slice(0, 60).padEnd(60)}`)
        : undefined,
    });
    if (showProgress) process.stderr.write("\r" + " ".repeat(80) + "\r");

    const displayFindings = opts.severity
      ? result.findings.filter((f) => SEVERITY_ORDER[f.severity] >= SEVERITY_ORDER[opts.severity!])
      : result.findings;
    // Summary must describe the displayed findings, not the unfiltered set.
    const displaySummary = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    for (const f of displayFindings) displaySummary[f.severity]++;
    const display = { ...result, findings: displayFindings, summary: displaySummary };
    const report =
      opts.format === "json" ? toJsonReport(display)
      : opts.format === "html" ? toHtmlReport(display)
      : opts.format === "markdown" ? toMarkdownReport(display)
      : toTerminalReport(display);

    if (opts.out) {
      await writeFile(opts.out, report + "\n", "utf8"); // oss-scanner-ignore: path-traversal — CLI user explicitly chooses the output path
      console.log(
        `اتكتب التقرير في ${opts.out} — النتيجة ${result.score}/100، ` +
        `حرج ${result.summary.critical}، عالي ${result.summary.high}، متوسط ${result.summary.medium}` +
        (result.incomplete ? " (فحص غير مكتمل)" : ""),
      );
    } else {
      console.log(report);
    }

    if (opts.failOn !== "none" &&
        result.findings.some((f) => SEVERITY_ORDER[f.severity] >= SEVERITY_ORDER[opts.failOn as Severity])) {
      process.exitCode = 1;
    }
  } finally {
    process.off("SIGINT", onSigint);
  }
}

main().catch((err: unknown) => {
  console.error(`خطأ: ${err instanceof Error ? err.message : String(err)}`);
  process.exitCode = 2;
});
