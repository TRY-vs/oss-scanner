import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtemp, readFile, rm, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { promisify } from "node:util";
import { analyzeAst } from "./ast.js";
import { DEFAULT_CONFIG, loadConfig, mergeConfig } from "./config.js";
import { osvFindings, parseDependencies, riskyDepFindings } from "./deps.js";
import { LINE_RULES } from "./rules.js";
import {
  compileCustomPatterns, findHighEntropy, findSecretAssignments, redact, SECRET_PATTERNS,
} from "./secrets.js";
import { CODE_EXT, globToRegExp, isScannable, readTextFile, walk } from "./walker.js";
import {
  SEVERITY_ORDER, type Confidence, type Finding, type ScanOptions,
  type ScanResult, type Severity,
} from "./types.js";

export { redact } from "./secrets.js";

const execFileAsync = promisify(execFile);
export const VERSION = "2.0.0";

const DEDUCTION: Record<Severity, number> = { critical: 25, high: 12, medium: 5, low: 2, info: 0 };
const CONF_FACTOR: Record<Confidence, number> = { confirmed: 1, high: 0.9, medium: 0.6, low: 0.3 };
const RULE_CAP = 40; // one noisy rule cannot zero the score alone

function findingId(f: Finding): string {
  return createHash("sha256")
    .update(`${f.ruleId}|${f.file}|${f.line ?? ""}|${f.column ?? ""}|${f.title}`)
    .digest("hex").slice(0, 12);
}

function parseIgnoreDirective(line: string): { all: boolean; rules: Set<string> } | null {
  const m = line.match(/oss-scanner-ignore(?:-next-line)?(?::\s*([a-z0-9,\- ]+))?/i);
  if (!m) return null;
  if (!m[1]) return { all: true, rules: new Set() };
  return { all: false, rules: new Set(m[1].split(/[,\s]+/).filter(Boolean)) };
}

interface LineScanCtx {
  disabled: Set<string>;
  honorSuppressions: boolean;
  secretPatterns: typeof SECRET_PATTERNS;
}

function scanLines(rel: string, content: string, ctx: LineScanCtx, out: Finding[]): void {
  const ext = path.posix.extname(rel).slice(1).toLowerCase();
  const isCode = CODE_EXT.has(ext);
  const lines = content.split(/\r?\n/);
  let ignoreNext: { all: boolean; rules: Set<string> } | null = null;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    const directive = ctx.honorSuppressions ? parseIgnoreDirective(line) : null;
    const isNextDirective = /oss-scanner-ignore-next-line/i.test(line);
    const suppressed = (ruleId: string) =>
      Boolean(
        (directive && !isNextDirective && (directive.all || directive.rules.has(ruleId))) ||
        (ignoreNext && (ignoreNext.all || ignoreNext.rules.has(ruleId))),
      );
    const base = { id: "", file: rel, line: i + 1, snippet: redact(line, ctx.secretPatterns) };

    // Secrets (all text files, including .env and config)
    let secretHit = false;
    for (const p of ctx.secretPatterns) {
      if (ctx.disabled.has(p.id) || suppressed(p.id)) continue;
      const m = line.match(p.pattern);
      if (!m) continue;
      secretHit = true;
      out.push({
        ...base, ruleId: p.id, severity: p.severity, confidence: "confirmed",
        category: "secrets", title: p.title, message: p.message, fix: p.fix, cwe: p.cwe,
        column: (m.index ?? 0) + 1,
      });
    }
    if (!secretHit && !ctx.disabled.has("secret-assignment") && !suppressed("secret-assignment")) {
      for (const hit of findSecretAssignments(line)) {
        out.push({
          ...base, ruleId: "secret-assignment", severity: "high", confidence: "medium",
          category: "secrets", title: "قيمة سرية ثابتة في الكود", cwe: "CWE-798",
          message: `متغير «${hit.name}» واخد قيمة نصية ثابتة (${hit.valueLength} حرف) بدل ما يقرأ من البيئة.`,
          fix: "انقل القيمة لـ .env واقرأها بـ process.env، ولو القيمة حقيقية واترفعت قبل كده غيّرها.",
        });
      }
    }
    if (!secretHit && isCode && !ctx.disabled.has("secret-high-entropy") && !suppressed("secret-high-entropy") && findHighEntropy(line)) {
      out.push({
        ...base, ruleId: "secret-high-entropy", severity: "info", confidence: "low",
        category: "secrets", title: "نص عالي العشوائية (احتمال سر)", cwe: "CWE-798",
        message: "لقينا نص طويل عالي العشوائية؛ ممكن يكون مفتاح بصيغة غير معروفة، وممكن يكون معرف عادي. راجعه بنفسك.",
        fix: "لو ده سر فعلًا انقله لـ .env وغيّره؛ لو معرف عادي تجاهل التنبيه.",
      });
    }

    for (const rule of LINE_RULES) {
      if (ctx.disabled.has(rule.id) || suppressed(rule.id)) continue;
      // AST covers these precisely in code files (comments/strings won't false-positive).
      if (isCode && rule.astCovered) continue;
      if (rule.extensions && !rule.extensions.includes(ext)) continue;
      if (!rule.patterns.some((p) => p.test(line))) continue;
      if (rule.guard && !rule.guard(line)) continue;
      out.push({
        ...base, ruleId: rule.id, severity: rule.severity, confidence: rule.confidence,
        category: rule.category, title: rule.title, message: rule.message,
        impact: rule.impact, fix: rule.fix, cwe: rule.cwe,
      });
    }
    ignoreNext = isNextDirective ? directive : null;
  }
}

async function gitTrackedFiles(root: string): Promise<Set<string> | null> {
  try {
    await stat(path.join(root, ".git"));
  } catch {
    return null; // no git metadata at scan root: tracking status unknown
  }
  try {
    const { stdout } = await execFileAsync("git", ["-C", root, "ls-files", "-z"], {
      timeout: 30_000, maxBuffer: 20 * 1024 * 1024,
      env: { ...process.env, GIT_TERMINAL_PROMPT: "0" },
    });
    return new Set(stdout.split("\0").filter(Boolean));
  } catch {
    return null;
  }
}

const ENV_EXAMPLE = /\.(example|sample|template|dist)$/i;

function envFindings(
  relFiles: Set<string>, tracked: Set<string> | null,
  gitignoreCovers: (rel: string) => boolean, disabled: Set<string>, out: Finding[],
): void {
  for (const rel of relFiles) {
    const base = path.posix.basename(rel);
    if (!(base === ".env" || base.startsWith(".env.")) || ENV_EXAMPLE.test(base)) continue;
    if (tracked?.has(rel)) {
      if (disabled.has("env-committed")) continue;
      out.push({
        id: "", ruleId: "env-committed", severity: "critical", confidence: "confirmed",
        category: "secrets", title: "ملف .env متعقب في Git", file: rel, cwe: "CWE-798",
        message: "الملف ده داخل Git فعلًا (git ls-files)؛ لو الريبو اترفع أو اتشارك، كل الأسرار اللي فيه مكشوفة.",
        impact: "أي حد معاه نسخة من الريبو يقدر يستخدم التوكنات والمفاتيح اللي جوه.",
        fix: "شيله من Git (git rm --cached .env)، ضيفه لـ .gitignore، وغيّر كل سر كان جواه. خلي .env.example بس بقيم وهمية.",
      });
    } else if (tracked && gitignoreCovers(rel)) {
      if (disabled.has("env-ignored-local")) continue;
      out.push({
        id: "", ruleId: "env-ignored-local", severity: "info", confidence: "confirmed",
        category: "secrets", title: "ملف .env محلي متجاهل في Git", file: rel,
        message: "الملف موجود محليًا بس مش متعقب ومتغطي بـ .gitignore — ده الوضع الصح. بس اتأكد إنه مش هيترفع بأي طريقة تانية (zip، مشاركة مجلد).",
        fix: "مفيش إجراء مطلوب؛ خليك محافظ على .gitignore.",
      });
    } else {
      if (disabled.has("env-untracked")) continue;
      out.push({
        id: "", ruleId: "env-untracked", severity: "high", confidence: tracked ? "high" : "medium",
        category: "secrets", title: "ملف .env موجود داخل المشروع", file: rel, cwe: "CWE-798",
        message: tracked
          ? "الملف مش متعقب في Git حاليًا، لكنه مش متغطي بـ .gitignore، فممكن يترفع بالغلط مع أي commit."
          : "مفيش بيانات Git عند جذر الفحص، فمش قادرين نأكد إذا كان الملف ده اترفع قبل كده ولا لا. لو المشروع ده نسخة من ريبو عام، اعتبر أسراره مكشوفة.",
        fix: "ضيف .env لـ .gitignore، ولو اترفع في أي وقت غيّر كل الأسرار اللي جواه.",
      });
    }
  }
}

async function projectChecks(
  root: string, relFiles: Set<string>, tracked: Set<string> | null,
  gitignoreCoversEnv: boolean, disabled: Set<string>, out: Finding[],
): Promise<void> {
  envFindings(relFiles, tracked, () => gitignoreCoversEnv, disabled, out);
  const rootFiles = [...relFiles].filter((f) => !f.includes("/"));
  const hasCode = [...relFiles].some((f) => /\.(js|ts|tsx|jsx|mjs|cjs)$/.test(f));
  if (hasCode && !gitignoreCoversEnv && !disabled.has("gitignore-env")) {
    out.push({
      id: "", ruleId: "gitignore-env", severity: "medium", confidence: "confirmed",
      category: "project", title: ".gitignore مش بيغطي .env", file: ".gitignore",
      message: "مفيش قاعدة تمنع رفع ملف .env بالغلط مع أي commit.",
      fix: "ضيف سطرين في .gitignore: ‏.env و .env.* مع استثناء !.env.example لو حابب.",
    });
  }
  if (!rootFiles.some((f) => /^licen[cs]e(\..*)?$/i.test(f)) && !disabled.has("no-license")) {
    out.push({
      id: "", ruleId: "no-license", severity: "low", confidence: "confirmed", category: "project",
      title: "مفيش ملف LICENSE", file: "LICENSE",
      message: "من غير ترخيص، قانونيًا محدش له حق يستخدم أو يعدل الكود حتى لو الريبو عام.",
      fix: "ضيف ملف LICENSE (MIT اختيار شائع للمشاريع المفتوحة).",
    });
  }
  if (!rootFiles.some((f) => /^readme(\..*)?$/i.test(f)) && !disabled.has("no-readme")) {
    out.push({
      id: "", ruleId: "no-readme", severity: "low", confidence: "confirmed", category: "project",
      title: "مفيش README", file: "README.md",
      message: "المشروع من غير شرح؛ اللي يجربه مش هيعرف يشغله ولا يظبط التوكنات بأمان.",
      fix: "اكتب README فيه طريقة التشغيل ومتغيرات البيئة المطلوبة من غير أي قيم حقيقية.",
    });
  }
  void root;
}

function gradeFor(score: number, summary: Record<Severity, number>): string {
  if (summary.critical > 0) return "خطر — فيه أسرار أو مشاكل حرجة لازم تتصلح فورًا";
  if (score >= 90) return "ممتاز";
  if (score >= 75) return "جيد";
  if (score >= 50) return "يحتاج مراجعة";
  return "ضعيف — راجع النتائج قبل النشر";
}

export async function scanPath(
  rootInput: string, targetLabel?: string, options: ScanOptions = {},
): Promise<ScanResult> {
  const started = Date.now();
  const root = path.resolve(rootInput);
  const info = await stat(root).catch(() => null);
  if (!info || !info.isDirectory()) throw new Error(`المسار مش موجود أو مش مجلد: ${rootInput}`);

  const loaded = options.untrusted
    ? { config: structuredClone(DEFAULT_CONFIG), warnings: [] as string[] }
    : await loadConfig(root, options.configPath);
  const config = mergeConfig(loaded.config, options.config);
  const warnings: string[] = [...loaded.warnings];
  const maxFiles = options.maxFiles ?? config.limits.maxFiles;
  const maxFileBytes = options.maxFileBytes ?? config.limits.maxFileBytes;
  const disabled = new Set(config.disabledRules);
  const online = options.online ?? (!config.offline && config.dependencyAudit.online);

  const { files, truncated, unreadable, gitignore } = await walk(root, {
    ignoreRes: config.ignore.map(globToRegExp),
    maxFiles,
    respectGitignore: !options.untrusted,
  });
  const relFiles = new Set(files);
  let incomplete = truncated || unreadable.length > 0;
  if (truncated) warnings.push(`الفحص غير مكتمل: وصلنا لحد ${maxFiles} ملف (الأهم اتفحص الأول). ارفع limits.maxFiles لو عايز تغطية كاملة.`);
  for (const u of unreadable.slice(0, 5)) warnings.push(`مجلد غير قابل للقراءة: ${u}`);

  const secretPatterns = [...SECRET_PATTERNS, ...compileCustomPatterns(config.customSecretPatterns)];
  const findings: Finding[] = [];
  let filesScanned = 0;
  const scannable = files.filter(isScannable);

  for (let idx = 0; idx < scannable.length; idx++) {
    if (options.signal?.aborted) {
      incomplete = true;
      warnings.push("الفحص اتلغى قبل ما يكمل.");
      break;
    }
    const rel = scannable[idx]!;
    options.onProgress?.(idx + 1, scannable.length, rel);
    const read = await readTextFile(root, rel, maxFileBytes);
    if ("skip" in read) {
      incomplete = true;
      if (warnings.length < 20) warnings.push(`اتخطى: ${read.skip}`);
      continue;
    }
    filesScanned++;
    scanLines(rel, read.content, { disabled, honorSuppressions: !options.untrusted, secretPatterns }, findings);
    const ext = path.posix.extname(rel).slice(1).toLowerCase();
    if (CODE_EXT.has(ext)) {
      try {
        const astFindings = analyzeAst(rel, read.content, disabled);
        // analyzeAst redacts snippets with default patterns only; re-redact
        // with caller custom patterns so a custom-pattern secret sharing a
        // line with an AST finding cannot leak through its snippet.
        for (const f of astFindings) {
          if (f.snippet) f.snippet = redact(f.snippet, secretPatterns);
        }
        if (options.untrusted) {
          findings.push(...astFindings);
        } else {
          // Honor inline oss-scanner-ignore directives for AST findings too.
          const srcLines = read.content.split(/\r?\n/);
          const suppressedAt = (line: number, ruleId: string): boolean => {
            const same = parseIgnoreDirective(srcLines[line - 1] ?? "");
            if (same && !/oss-scanner-ignore-next-line/i.test(srcLines[line - 1] ?? "") &&
                (same.all || same.rules.has(ruleId))) return true;
            const prev = srcLines[line - 2] ?? "";
            if (/oss-scanner-ignore-next-line/i.test(prev)) {
              const d = parseIgnoreDirective(prev);
              if (d && (d.all || d.rules.has(ruleId))) return true;
            }
            return false;
          };
          findings.push(...astFindings.filter((f) => !f.line || !suppressedAt(f.line, f.ruleId)));
        }
      } catch {
        incomplete = true;
        warnings.push(`تعذر تحليل AST للملف: ${rel}`);
      }
    }
  }

  const parsedDeps = await parseDependencies(root, relFiles);
  findings.push(...riskyDepFindings(parsedDeps, disabled));
  if (online) {
    const osv = await osvFindings(parsedDeps, { fetchImpl: options.fetchImpl, disabled });
    findings.push(...osv.findings);
    warnings.push(...osv.warnings);
  }

  const tracked = await gitTrackedFiles(root);
  await projectChecks(root, relFiles, tracked, gitignore?.coversEnv() ?? false, disabled, findings);

  // Severity overrides + config suppressions (never from untrusted repo config:
  // in untrusted mode config comes only from the caller, which is fine).
  for (const f of findings) {
    const override = config.severityOverrides[f.ruleId];
    if (override) f.severity = override;
  }
  const kept = findings.filter(
    (f) => !config.suppressions.some(
      (s) => s.ruleId === f.ruleId && s.file === f.file && (s.line === undefined || s.line === f.line),
    ),
  );

  const seen = new Set<string>();
  const deduped = kept.filter((f) => {
    const key = `${f.ruleId}|${f.file}|${f.line ?? ""}|${f.title}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
  for (const f of deduped) f.id = findingId(f);
  deduped.sort(
    (a, b) =>
      SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity] ||
      a.file.localeCompare(b.file) || (a.line ?? 0) - (b.line ?? 0),
  );

  const summary: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of deduped) summary[f.severity]++;

  const perRule = new Map<string, number>();
  for (const f of deduped) {
    const d = DEDUCTION[f.severity] * CONF_FACTOR[f.confidence];
    perRule.set(f.ruleId, Math.min(RULE_CAP, (perRule.get(f.ruleId) ?? 0) + d));
  }
  const totalDeduction = [...perRule.values()].reduce((a, b) => a + b, 0);
  const score = Math.max(0, Math.round(100 - totalDeduction));
  const scoreBreakdown = [...perRule.entries()]
    .filter(([, d]) => d > 0)
    .sort((a, b) => b[1] - a[1])
    .map(([rule, d]) => `${rule}: -${Math.round(d * 10) / 10}`);
  if (summary.info > 0) scoreBreakdown.push(`نتائج info (${summary.info}) لا تخصم من النتيجة.`);

  return {
    target: targetLabel ?? root,
    scannedAt: new Date().toISOString(),
    durationMs: Date.now() - started,
    filesScanned,
    filesDiscovered: files.length,
    incomplete,
    findings: deduped,
    summary,
    score,
    grade: gradeFor(score, summary),
    scoreBreakdown,
    warnings,
  };
}

export function isGitHubUrl(target: string): boolean {
  return /^https:\/\/github\.com\/[\w.-]+\/[\w.-]+?(?:\.git)?\/?$/.test(target.trim()) ||
    /^git@github\.com:[\w.-]+\/[\w.-]+?(?:\.git)?$/.test(target.trim());
}

function normalizeGitHubUrl(target: string): string {
  const t = target.trim();
  const ssh = t.match(/^git@github\.com:([\w.-]+\/[\w.-]+?)(?:\.git)?$/);
  if (ssh) return `https://github.com/${ssh[1]}.git`;
  const url = new URL(t);
  if (url.hostname !== "github.com") throw new Error("الرابط لازم يكون من github.com");
  const clean = url.pathname.replace(/\/$/, "");
  return `https://github.com${clean}${clean.endsWith(".git") ? "" : ".git"}`;
}

/** Scan a local path or a public GitHub repo URL (shallow clone to a temp dir, always cleaned up). */
export async function scanTarget(target: string, options: ScanOptions = {}): Promise<ScanResult> {
  if (!isGitHubUrl(target)) return scanPath(target, undefined, options);
  const cloneUrl = normalizeGitHubUrl(target);
  const tmp = await mkdtemp(path.join(tmpdir(), "oss-scanner-"));
  try {
    try {
      await execFileAsync(
        "git",
        ["clone", "--depth", "1", "--single-branch", "--no-tags", "--", cloneUrl, tmp],
        {
          timeout: 120_000, maxBuffer: 10 * 1024 * 1024,
          env: { ...process.env, GIT_TERMINAL_PROMPT: "0", GIT_CONFIG_NOSYSTEM: "1" },
          signal: options.signal,
        },
      );
    } catch (err) {
      if (options.signal?.aborted) throw new Error("الفحص اتلغى.");
      const msg = err instanceof Error ? err.message : String(err);
      throw new Error(`فشل نسخ الريبو من GitHub (اتأكد إن الرابط عام وصح): ${redact(msg.split("\n")[0] ?? "")}`);
    }
    // A cloned repo is ALWAYS untrusted: its config/.gitignore/suppressions
    // must not hide findings, and a caller-passed untrusted:false must not
    // override that. Other caller options/config still apply. Scan errors
    // propagate as-is instead of being mislabeled as clone failures.
    return await scanPath(tmp, target.trim(), { ...options, untrusted: true });
  } finally {
    await rm(tmp, { recursive: true, force: true }).catch(() => undefined);
  }
}
