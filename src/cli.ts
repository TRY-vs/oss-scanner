#!/usr/bin/env tsx
import { writeFile } from "node:fs/promises";
import { scanTarget } from "./scanner.js";
import { toJsonReport, toMarkdownReport } from "./report.js";
import { SEVERITY_ORDER, type Severity } from "./types.js";

const HELP = `OSS Scanner — فحص أمان لمشاريع JS/TS وبوتات Discord

الاستخدام:
  npm run scan -- <مسار-المشروع | رابط-GitHub> [خيارات]

الخيارات:
  --json              اطبع التقرير JSON بدل Markdown
  --out <ملف>         اكتب التقرير في ملف بدل الطباعة
  --fail-on <مستوى>   اخرج بكود خطأ لو فيه نتيجة بالمستوى ده أو أعلى
                      (critical | high | medium | low | info | none)
                      الافتراضي: critical
  --help              اعرض المساعدة

أمثلة:
  npm run scan -- ./my-bot
  npm run scan -- https://github.com/owner/repo
  npm run scan -- ./my-bot --json --out report.json
`;

interface Options {
  target: string;
  json: boolean;
  out?: string;
  failOn: Severity | "none";
}

function parseArgs(argv: string[]): Options {
  const args = argv[0] === "scan" ? argv.slice(1) : argv;
  let target = "";
  let json = false;
  let out: string | undefined;
  let failOn: Options["failOn"] = "critical";

  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    if (arg === "--json") json = true;
    else if (arg === "--out") out = args[++i];
    else if (arg === "--fail-on") {
      const value = args[++i] as Options["failOn"];
      if (!["critical", "high", "medium", "low", "info", "none"].includes(value)) {
        throw new Error(`قيمة --fail-on غير صحيحة: ${value}`);
      }
      failOn = value;
    } else if (arg.startsWith("--")) {
      throw new Error(`خيار غير معروف: ${arg}`);
    } else if (!target) {
      target = arg;
    } else {
      throw new Error(`وسيط زيادة: ${arg}`);
    }
  }
  if (!target) throw new Error("لازم تحدد مسار مشروع أو رابط GitHub.\n\n" + HELP);
  return { target, json, out, failOn };
}

async function main(): Promise<void> {
  const argv = process.argv.slice(2);
  if (argv.length === 0 || argv.includes("--help") || argv.includes("-h")) {
    console.log(HELP);
    return;
  }
  const opts = parseArgs(argv);
  const result = await scanTarget(opts.target);
  const report = opts.json ? toJsonReport(result) : toMarkdownReport(result);

  if (opts.out) {
    await writeFile(opts.out, report + "\n", "utf8");
    console.log(
      `اتكتب التقرير في ${opts.out} — النتيجة ${result.score}/100، ` +
        `حرج ${result.summary.critical}، عالي ${result.summary.high}، متوسط ${result.summary.medium}`,
    );
  } else {
    console.log(report);
  }

  if (opts.failOn !== "none") {
    const threshold = SEVERITY_ORDER[opts.failOn];
    if (result.findings.some((f) => SEVERITY_ORDER[f.severity] >= threshold)) {
      process.exitCode = 1;
    }
  }
}

main().catch((err: unknown) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exitCode = 2;
});
