import { execFile } from "node:child_process";
import { mkdtemp, readdir, readFile, rm, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { promisify } from "node:util";
import { LINE_RULES, RISKY_DEPS } from "./rules.js";
import {
  SEVERITY_ORDER,
  type Finding,
  type ScanResult,
  type ScannerConfig,
  type Severity,
} from "./types.js";

const execFileAsync = promisify(execFile);

const SKIP_DIRS = new Set([
  "node_modules", ".git", "dist", "build", "out", "coverage",
  ".next", ".nuxt", "vendor", "__pycache__", ".cache", "tmp",
]);

const TEXT_EXT = new Set([
  "js", "ts", "tsx", "jsx", "mjs", "cjs", "mts", "cts", "json",
  "yml", "yaml", "toml", "txt", "md", "sh", "env", "cfg", "ini",
]);

const MAX_FILE_BYTES = 512 * 1024;
const MAX_FILES = 5000;

const SCORE_DEDUCTION: Record<Severity, number> = {
  critical: 25, high: 12, medium: 5, low: 2, info: 0,
};

function globToRegExp(glob: string): RegExp {
  const escaped = glob
    .replace(/[.+^${}()|[\]\\]/g, "\\$&")
    .replace(/\*\*/g, "\0")
    .replace(/\*/g, "[^/]*")
    .replace(/\?/g, "[^/]")
    .replace(/\0/g, ".*");
  return new RegExp(`^${escaped}$`);
}

async function loadConfig(root: string): Promise<ScannerConfig> {
  try {
    const raw = await readFile(path.join(root, ".oss-scanner.json"), "utf8");
    const parsed = JSON.parse(raw) as Partial<ScannerConfig>;
    return {
      ignore: Array.isArray(parsed.ignore) ? parsed.ignore.filter((x) => typeof x === "string") : [],
      disabledRules: Array.isArray(parsed.disabledRules)
        ? parsed.disabledRules.filter((x) => typeof x === "string")
        : [],
    };
  } catch {
    return { ignore: [], disabledRules: [] };
  }
}

/** Never echo a secret back in a report. */
export function redact(line: string): string {
  return line
    .replace(/\b[MN][A-Za-z0-9_-]{23,28}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,}\b/g, "[REDACTED-DISCORD-TOKEN]")
    .replace(/discord(?:app)?\.com\/api\/webhooks\/\d+\/[A-Za-z0-9_-]+/g, "discord.com/api/webhooks/[REDACTED]")
    .replace(/((?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql):\/\/[^\s:'"\/]+:)[^\s@'"]+@/g, "$1[REDACTED]@")
    .replace(/\b(?:ghp_[A-Za-z0-9]+|github_pat_[A-Za-z0-9_]+|AKIA[0-9A-Z]{16}|sk-(?:proj-)?[A-Za-z0-9_-]+|xox[baprs]-[A-Za-z0-9-]+|AIza[0-9A-Za-z_-]+)\b/g, "[REDACTED-SECRET]")
    .replace(
      /(\b(?:api[_-]?key|apikey|secret|password|passwd|access[_-]?token|auth[_-]?token|bot[_-]?token|token)\b\s*[:=]\s*)['"`][^'"`]*['"`]/gi,
      "$1'[REDACTED]'",
    )
    .trim()
    .slice(0, 160);
}

interface WalkResult {
  files: string[];
  truncated: boolean;
}

async function walk(root: string, ignoreRes: RegExp[]): Promise<WalkResult> {
  const files: string[] = [];
  let truncated = false;

  async function visit(dir: string): Promise<void> {
    if (files.length >= MAX_FILES) {
      truncated = true;
      return;
    }
    let entries;
    try {
      entries = await readdir(dir, { withFileTypes: true });
    } catch {
      return;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      if (files.length >= MAX_FILES) {
        truncated = true;
        return;
      }
      const full = path.join(dir, entry.name);
      const rel = path.relative(root, full).split(path.sep).join("/");
      if (entry.isSymbolicLink()) continue;
      if (entry.isDirectory()) {
        if (SKIP_DIRS.has(entry.name)) continue;
        if (ignoreRes.some((re) => re.test(rel) || re.test(`${rel}/`))) continue;
        await visit(full);
      } else if (entry.isFile()) {
        if (ignoreRes.some((re) => re.test(rel))) continue;
        files.push(full);
      }
    }
  }

  await visit(root);
  return { files, truncated };
}

function isScannable(file: string): boolean {
  const base = path.basename(file);
  if (base === ".env" || base.startsWith(".env.")) return true;
  const ext = path.extname(base).slice(1).toLowerCase();
  return TEXT_EXT.has(ext);
}

function parseIgnoreDirective(line: string): { all: boolean; rules: Set<string> } | null {
  const m = line.match(/oss-scanner-ignore(?:-next-line)?(?::\s*([a-z0-9,\- ]+))?/i);
  if (!m) return null;
  if (!m[1]) return { all: true, rules: new Set() };
  return { all: false, rules: new Set(m[1].split(/[,\s]+/).filter(Boolean)) };
}

function scanLines(rel: string, content: string, disabled: Set<string>, out: Finding[]): void {
  const ext = path.extname(rel).slice(1).toLowerCase();
  const lines = content.split(/\r?\n/);
  let ignoreNext: { all: boolean; rules: Set<string> } | null = null;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    const directive = parseIgnoreDirective(line);
    const isNextDirective = /oss-scanner-ignore-next-line/i.test(line);
    const suppressed = (ruleId: string): boolean => {
      if (directive && !isNextDirective && (directive.all || directive.rules.has(ruleId))) return true;
      if (ignoreNext && (ignoreNext.all || ignoreNext.rules.has(ruleId))) return true;
      return false;
    };

    for (const rule of LINE_RULES) {
      if (disabled.has(rule.id) || suppressed(rule.id)) continue;
      if (rule.extensions && !rule.extensions.includes(ext)) continue;
      if (!rule.patterns.some((p) => p.test(line))) continue;
      if (rule.guard && !rule.guard(line)) continue;
      out.push({
        ruleId: rule.id,
        severity: rule.severity,
        title: rule.title,
        file: rel,
        line: i + 1,
        message: rule.message,
        fix: rule.fix,
        snippet: redact(line),
      });
    }
    ignoreNext = isNextDirective ? directive : null;
  }
}

function compareVersions(a: string, b: string): number {
  const pa = a.split(".").map((n) => parseInt(n, 10) || 0);
  const pb = b.split(".").map((n) => parseInt(n, 10) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const d = (pa[i] ?? 0) - (pb[i] ?? 0);
    if (d !== 0) return d;
  }
  return 0;
}

function cleanVersion(range: string): string | null {
  const m = range.match(/(\d+\.\d+\.\d+)/);
  return m ? m[1]! : null;
}

async function scanPackageJson(
  root: string,
  relFiles: Set<string>,
  disabled: Set<string>,
  out: Finding[],
): Promise<void> {
  if (!relFiles.has("package.json")) return;
  let pkg: Record<string, unknown>;
  try {
    pkg = JSON.parse(await readFile(path.join(root, "package.json"), "utf8")) as Record<string, unknown>;
  } catch {
    out.push({
      ruleId: "package-json-invalid",
      severity: "low",
      title: "package.json غير صالح",
      file: "package.json",
      message: "الملف مش JSON صالح، فمعرفناش نفحص الاعتماديات.",
      fix: "صلّح صيغة package.json وتأكد إنه JSON سليم.",
    });
    return;
  }

  const deps: Record<string, string> = {};
  for (const field of ["dependencies", "devDependencies", "peerDependencies"]) {
    const section = pkg[field];
    if (section && typeof section === "object") {
      for (const [name, version] of Object.entries(section as Record<string, unknown>)) {
        if (typeof version === "string") deps[name] = version;
      }
    }
  }

  for (const risky of RISKY_DEPS) {
    const range = deps[risky.name];
    if (!range || disabled.has("risky-dependency")) continue;
    const version = cleanVersion(range);
    if (risky.fixedIn && version && compareVersions(version, risky.fixedIn) >= 0) continue;
    out.push({
      ruleId: "risky-dependency",
      severity: risky.severity,
      title: `اعتمادية خطرة أو قديمة: ${risky.name}`,
      file: "package.json",
      message: `${risky.note} (المطلوب: ${range}${risky.fixedIn ? `، والإصلاح من ${risky.fixedIn}` : ""})`,
      fix: risky.fixedIn
        ? `حدّث ${risky.name} إلى ${risky.fixedIn} أو أحدث، وجرّب المشروع بعد التحديث.`
        : `استبدل ${risky.name} ببديل مدعوم وحديث.`,
    });
  }

  const scripts = pkg.scripts;
  if (scripts && typeof scripts === "object" && !disabled.has("install-script")) {
    for (const hook of ["preinstall", "install", "postinstall"]) {
      const cmd = (scripts as Record<string, unknown>)[hook];
      if (typeof cmd === "string" && cmd.trim()) {
        out.push({
          ruleId: "install-script",
          severity: "info",
          title: `سكربت تثبيت تلقائي (${hook})`,
          file: "package.json",
          message: `المشروع بينفذ أمر تلقائيًا وقت npm install: ${cmd.slice(0, 80)} — راجعه قبل ما تثبت المشروع عندك.`,
          fix: "تأكد إن السكربت ضروري ومفهوم، وشيله لو مش لازم.",
        });
      }
    }
  }

  const hasLock = ["package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb"].some((f) =>
    relFiles.has(f),
  );
  if (Object.keys(deps).length > 0 && !hasLock && !disabled.has("no-lockfile")) {
    out.push({
      ruleId: "no-lockfile",
      severity: "info",
      title: "مفيش ملف قفل اعتماديات (lockfile)",
      file: "package.json",
      message: "من غير lockfile، كل تثبيت ممكن يجيب إصدارات مختلفة، وده بيصعّب تتبع الثغرات.",
      fix: "ارفع package-lock.json (أو ما يعادله) مع المشروع.",
    });
  }
}

async function projectChecks(
  root: string,
  relFiles: Set<string>,
  disabled: Set<string>,
  out: Finding[],
): Promise<void> {
  const rootFiles = [...relFiles].filter((f) => !f.includes("/"));

  for (const rel of relFiles) {
    const base = path.basename(rel);
    if (
      (base === ".env" || (base.startsWith(".env.") && !/\.(example|sample|template)$/i.test(base))) &&
      !disabled.has("env-committed")
    ) {
      out.push({
        ruleId: "env-committed",
        severity: "critical",
        title: "ملف .env موجود داخل المشروع",
        file: rel,
        message: "ملف .env عادة فيه التوكنات والأسرار. لو اترفع على GitHub أو اتشارك، كل اللي فيه يعتبر مكشوف.",
        fix: "شيله من الريبو (git rm --cached .env)، ضيفه لـ .gitignore، وغيّر أي سر كان جواه. خلي .env.example بس بقيم وهمية.",
      });
    }
  }

  const hasCode = [...relFiles].some((f) => /\.(js|ts|tsx|jsx|mjs|cjs)$/.test(f));
  if (hasCode && !disabled.has("gitignore-env")) {
    let covered = false;
    if (relFiles.has(".gitignore")) {
      try {
        const gi = await readFile(path.join(root, ".gitignore"), "utf8");
        covered = gi
          .split(/\r?\n/)
          .map((l) => l.trim())
          .some((l) => [".env", ".env*", "*.env", "**/.env", ".env.*"].includes(l));
      } catch {
        covered = false;
      }
    }
    if (!covered) {
      out.push({
        ruleId: "gitignore-env",
        severity: "medium",
        title: ".gitignore مش بيغطي .env",
        file: ".gitignore",
        message: "مفيش قاعدة تمنع رفع ملف .env بالغلط مع أي commit.",
        fix: "ضيف سطرين في .gitignore: ‏.env و .env.* مع استثناء !.env.example لو حابب.",
      });
    }
  }

  if (!rootFiles.some((f) => /^licen[cs]e(\..*)?$/i.test(f)) && !disabled.has("no-license")) {
    out.push({
      ruleId: "no-license",
      severity: "low",
      title: "مفيش ملف LICENSE",
      file: "LICENSE",
      message: "من غير ترخيص، قانونيًا محدش له حق يستخدم أو يعدل الكود حتى لو الريبو عام.",
      fix: "ضيف ملف LICENSE (MIT اختيار شائع للمشاريع المفتوحة).",
    });
  }
  if (!rootFiles.some((f) => /^readme(\..*)?$/i.test(f)) && !disabled.has("no-readme")) {
    out.push({
      ruleId: "no-readme",
      severity: "low",
      title: "مفيش README",
      file: "README.md",
      message: "المشروع من غير شرح؛ اللي يجربه مش هيعرف يشغله ولا يظبط التوكنات بأمان.",
      fix: "اكتب README فيه طريقة التشغيل ومتغيرات البيئة المطلوبة من غير أي قيم حقيقية.",
    });
  }
}

function gradeFor(score: number, summary: Record<Severity, number>): string {
  if (summary.critical > 0) return "خطر — فيه أسرار أو مشاكل حرجة لازم تتصلح فورًا";
  if (score >= 90) return "ممتاز";
  if (score >= 75) return "جيد";
  if (score >= 50) return "يحتاج مراجعة";
  return "ضعيف — راجع النتائج قبل النشر";
}

export async function scanPath(rootInput: string, targetLabel?: string): Promise<ScanResult> {
  const root = path.resolve(rootInput);
  const info = await stat(root).catch(() => null);
  if (!info || !info.isDirectory()) {
    throw new Error(`المسار مش موجود أو مش مجلد: ${rootInput}`);
  }

  const config = await loadConfig(root);
  const ignoreRes = config.ignore.map(globToRegExp);
  const disabled = new Set(config.disabledRules);
  const { files, truncated } = await walk(root, ignoreRes);
  const relOf = (full: string) => path.relative(root, full).split(path.sep).join("/");
  const relFiles = new Set(files.map(relOf));

  const findings: Finding[] = [];
  const warnings: string[] = [];
  if (truncated) warnings.push(`تم إيقاف الفحص عند ${MAX_FILES} ملف (المشروع أكبر من الحد).`);
  let filesScanned = 0;

  for (const full of files) {
    const rel = relOf(full);
    if (!isScannable(full)) continue;
    let content: string;
    try {
      const st = await stat(full);
      if (st.size > MAX_FILE_BYTES) {
        warnings.push(`تم تخطي ملف كبير: ${rel}`);
        continue;
      }
      content = await readFile(full, "utf8");
    } catch {
      continue;
    }
    if (content.includes("\0")) continue;
    filesScanned++;
    scanLines(rel, content, disabled, findings);
  }

  await scanPackageJson(root, relFiles, disabled, findings);
  await projectChecks(root, relFiles, disabled, findings);

  const seen = new Set<string>();
  const deduped = findings.filter((f) => {
    const key = `${f.ruleId}|${f.file}|${f.line ?? ""}|${f.title}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
  deduped.sort(
    (a, b) =>
      SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity] ||
      a.file.localeCompare(b.file) ||
      (a.line ?? 0) - (b.line ?? 0),
  );

  const summary: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of deduped) summary[f.severity]++;
  const score = Math.max(
    0,
    100 - deduped.reduce((sum, f) => sum + SCORE_DEDUCTION[f.severity], 0),
  );

  return {
    target: targetLabel ?? root,
    scannedAt: new Date().toISOString(),
    filesScanned,
    findings: deduped,
    summary,
    score,
    grade: gradeFor(score, summary),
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
  return `https://github.com${url.pathname.replace(/\/$/, "")}${url.pathname.endsWith(".git") ? "" : ".git"}`;
}

/** Scan a local path or a public GitHub repo URL (shallow clone to a temp dir). */
export async function scanTarget(target: string): Promise<ScanResult> {
  if (!isGitHubUrl(target)) return scanPath(target);
  const cloneUrl = normalizeGitHubUrl(target);
  const tmp = await mkdtemp(path.join(tmpdir(), "oss-scanner-"));
  try {
    await execFileAsync("git", ["clone", "--depth", "1", "--single-branch", "--", cloneUrl, tmp], {
      timeout: 120_000,
      maxBuffer: 10 * 1024 * 1024,
    });
    return await scanPath(tmp, target.trim());
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new Error(`فشل نسخ الريبو من GitHub (اتأكد إن الرابط عام وصح): ${msg.split("\n")[0]}`);
  } finally {
    await rm(tmp, { recursive: true, force: true }).catch(() => undefined);
  }
}
