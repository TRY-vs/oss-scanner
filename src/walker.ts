import { readdir, readFile, stat } from "node:fs/promises";
import path from "node:path";

export const SKIP_DIRS = new Set([
  "node_modules", ".git", "dist", "build", "out", "coverage",
  ".next", ".nuxt", "vendor", "__pycache__", ".cache", ".turbo", "target",
]);

export const TEXT_EXT = new Set([
  "js", "ts", "tsx", "jsx", "mjs", "cjs", "mts", "cts", "json", "jsonc",
  "yml", "yaml", "toml", "txt", "md", "sh", "bash", "env", "cfg", "ini",
  "html", "htm", "xml", "py", "rb", "go", "rs", "java", "php", "lock",
]);
export const CODE_EXT = new Set(["js", "ts", "tsx", "jsx", "mjs", "cjs", "mts", "cts"]);

export function globToRegExp(glob: string): RegExp {
  const escaped = glob
    .replace(/[.+^${}()|[\]\\]/g, "\\$&")
    .replace(/\*\*/g, "\0")
    .replace(/\*/g, "[^/]*")
    .replace(/\?/g, "[^/]")
    .replace(/\0/g, ".*");
  return new RegExp(`^${escaped}$`);
}

interface GitignoreRule { re: RegExp; negated: boolean; dirOnly: boolean }

/** Minimal .gitignore matcher: comments, negation, dir-only, anchored and basename patterns. */
export class Gitignore {
  private rules: GitignoreRule[] = [];
  constructor(content: string) {
    for (const rawLine of content.split(/\r?\n/)) {
      let line = rawLine.trim();
      if (!line || line.startsWith("#")) continue;
      const negated = line.startsWith("!");
      if (negated) line = line.slice(1);
      const dirOnly = line.endsWith("/");
      if (dirOnly) line = line.slice(0, -1);
      if (!line) continue;
      const anchored = line.includes("/");
      const pat = line.replace(/^\//, "");
      const body = globToRegExp(pat).source.slice(1, -1);
      const re = anchored
        ? new RegExp(`^${body}(/.*)?$`)
        : new RegExp(`(^|/)${body}(/.*)?$`);
      this.rules.push({ re, negated, dirOnly });
    }
  }
  ignores(rel: string, isDir: boolean): boolean {
    let ignored = false;
    for (const r of this.rules) {
      if (r.dirOnly && !isDir && !rel.includes("/")) {
        // dir-only pattern can still match a parent dir of a file
        if (!r.re.test(rel.split("/").slice(0, -1).join("/"))) continue;
      }
      if (r.re.test(rel)) ignored = !r.negated;
    }
    return ignored;
  }
  /** True if a pattern explicitly covers .env (for the gitignore-env check). */
  coversEnv(): boolean {
    return this.ignores(".env", false);
  }
}

export interface WalkResult {
  /** Relative POSIX paths discovered (before scannability filtering). */
  files: string[];
  truncated: boolean;
  unreadable: string[];
  gitignore: Gitignore | null;
}

const IMPORTANT = /(^|\/)(package\.json|.*-lock\.(json|yaml)|yarn\.lock|bun\.lockb?|\.env(\..*)?|\.gitignore|dockerfile)$/i;

export async function walk(
  root: string,
  opts: { ignoreRes: RegExp[]; maxFiles: number; respectGitignore: boolean },
): Promise<WalkResult> {
  let gitignore: Gitignore | null = null;
  try {
    gitignore = new Gitignore(await readFile(path.join(root, ".gitignore"), "utf8"));
  } catch { /* none */ }

  const found: string[] = [];
  const unreadable: string[] = [];
  let truncated = false;
  const maxFiles = Number.isFinite(opts.maxFiles) ? Math.max(0, Math.floor(opts.maxFiles)) : 0;

  const priority = (rel: string): number => {
    if (IMPORTANT.test(rel)) return 0;
    const ext = path.extname(rel).slice(1).toLowerCase();
    if (CODE_EXT.has(ext)) return 1;
    if (TEXT_EXT.has(ext)) return 2;
    return 3;
  };

  // Prioritize during discovery, not just in the final sort: important (0)
  // and code (1) files are always collected, so a flood of text/other files
  // early in alphabetical DFS order can never crowd out a package.json,
  // lockfile, .env, or source file that appears later (e.g. zzz/package.json
  // after thousands of junk files). Lower tiers get their own bounded caps
  // (text cannot be crowded out by "other" either) and hitting one only stops
  // collecting that tier — traversal keeps descending into directories
  // looking for higher-priority files. Total work is still bounded by a
  // generous hard cap on visited entries (files + dirs + skipped entries);
  // hitting it stops traversal and marks the walk truncated.
  const lowerTierCap = Math.max(maxFiles * 4, maxFiles);
  const visitedCap = Math.min(1_000_000, Math.max(100_000, maxFiles * 20));
  const tierCounts = [0, 0, 0, 0];
  let visited = 0;
  let stopped = false;

  async function visit(dir: string): Promise<void> {
    if (stopped) return;
    let entries;
    try {
      entries = await readdir(dir, { withFileTypes: true });
    } catch {
      unreadable.push(path.relative(root, dir).split(path.sep).join("/") || ".");
      return;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      if (stopped) return;
      if (visited >= visitedCap) { truncated = true; stopped = true; return; }
      visited++;
      const full = path.join(dir, entry.name);
      const rel = path.relative(root, full).split(path.sep).join("/");
      if (entry.isSymbolicLink()) continue; // never follow symlinks
      if (entry.isDirectory()) {
        if (SKIP_DIRS.has(entry.name)) continue;
        if (opts.ignoreRes.some((re) => re.test(rel) || re.test(`${rel}/`))) continue;
        if (opts.respectGitignore && gitignore?.ignores(rel, true)) continue;
        await visit(full);
      } else if (entry.isFile()) {
        if (opts.ignoreRes.some((re) => re.test(rel))) continue;
        // .env / lockfiles / package.json stay listed even if gitignored:
        // env classification and dependency analysis need to see them.
        const keepListed = IMPORTANT.test(rel);
        if (!keepListed && opts.respectGitignore && gitignore?.ignores(rel, false)) continue;
        const tier = priority(rel);
        if (tier >= 2 && tierCounts[tier]! >= lowerTierCap) {
          // This tier is full; keep traversing for important/code files.
          truncated = true;
          continue;
        }
        tierCounts[tier]!++;
        found.push(rel);
      }
    }
  }
  if (maxFiles === 0) truncated = true;
  else await visit(root);

  found.sort((a, b) => priority(a) - priority(b) || a.localeCompare(b));
  const files = found.slice(0, maxFiles);
  if (found.length > maxFiles) truncated = true;
  return { files, truncated, unreadable, gitignore };
}

export function isScannable(rel: string): boolean {
  const base = path.posix.basename(rel);
  if (base === ".env" || base.startsWith(".env.")) return true;
  if (base === "Dockerfile" || base === ".gitignore") return true;
  const ext = path.posix.extname(base).slice(1).toLowerCase();
  return TEXT_EXT.has(ext);
}

/** Read a file if it is text and within limits; returns null + reason otherwise. */
export async function readTextFile(
  root: string, rel: string, maxBytes: number,
): Promise<{ content: string } | { skip: string }> {
  const full = path.join(root, rel);
  try {
    const st = await stat(full);
    if (st.size > maxBytes) return { skip: `ملف كبير (${Math.round(st.size / 1024)}KB): ${rel}` };
    const buf = await readFile(full);
    if (buf.subarray(0, 8192).includes(0)) return { skip: `ملف ثنائي (binary): ${rel}` };
    return { content: buf.toString("utf8") };
  } catch {
    return { skip: `ملف غير قابل للقراءة: ${rel}` };
  }
}
