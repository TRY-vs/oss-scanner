import { createHash } from "node:crypto";
import { readFile, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { RISKY_DEPS } from "./rules.js";
import { redact } from "./secrets.js";
import type { Finding, Severity } from "./types.js";

export interface DepInfo {
  name: string;
  /** Resolved version from lockfile when available, else the declared range's base version. */
  version: string | null;
  range?: string;
  direct: boolean;
  source: string; // package.json | package-lock.json | pnpm-lock.yaml | yarn.lock | bun.lock
  /** Declared name when installed under an alias ("alias": "npm:real-pkg@^1"); `name` is the real package. */
  alias?: string;
  /** Internal workspace/link package rather than a registry package; excluded from risky/OSV checks. */
  workspace?: boolean;
}

interface SemVer {
  nums: [number, number, number];
  pre: (string | number)[];
}

function parseSemVer(v: string): SemVer | null {
  const m = v.trim().replace(/^v/, "").match(/^(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/);
  if (!m) return null;
  return {
    nums: [Number(m[1]), Number(m[2] ?? 0), Number(m[3] ?? 0)],
    pre: m[4] ? m[4].split(".").map((p) => (/^\d+$/.test(p) ? Number(p) : p)) : [],
  };
}

function compareSemVer(a: SemVer, b: SemVer): number {
  for (let i = 0; i < 3; i++) {
    const d = a.nums[i]! - b.nums[i]!;
    if (d !== 0) return d;
  }
  if (a.pre.length === 0 || b.pre.length === 0) return a.pre.length === b.pre.length ? 0 : a.pre.length === 0 ? 1 : -1;
  for (let i = 0; i < Math.max(a.pre.length, b.pre.length); i++) {
    const x = a.pre[i];
    const y = b.pre[i];
    if (x === undefined || y === undefined) return x === undefined ? -1 : 1;
    if (x === y) continue;
    if (typeof x === "number" && typeof y === "number") return x - y;
    if (typeof x === "number") return -1; // numeric identifiers sort before alphanumeric
    if (typeof y === "number") return 1;
    return x < y ? -1 : 1;
  }
  return 0;
}

export function compareVersions(a: string, b: string): number {
  const sa = parseSemVer(a);
  const sb = parseSemVer(b);
  if (sa && sb) return compareSemVer(sa, sb);
  const pa = a.replace(/^v/, "").split(/[.-]/).map((n) => parseInt(n, 10) || 0);
  const pb = b.replace(/^v/, "").split(/[.-]/).map((n) => parseInt(n, 10) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const d = (pa[i] ?? 0) - (pb[i] ?? 0);
    if (d !== 0) return d;
  }
  return 0;
}
export function cleanVersion(range: string): string | null {
  const m = range.match(/(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)/);
  return m ? m[1]! : null;
}

/** Split a declared spec into the real package (for `npm:` aliases) and the range to test versions against. */
function parseDeclaredSpec(range: string): { realName?: string; innerRange: string; workspace: boolean } {
  const spec = range.trim();
  if (spec.startsWith("npm:")) {
    const m = spec.slice(4).match(/^((?:@[^/@]+\/)?[^/@]+)(?:@(.+))?$/);
    if (m) return { realName: m[1]!, innerRange: m[2] ?? "*", workspace: false };
    return { innerRange: "*", workspace: false };
  }
  if (spec.startsWith("workspace:")) return { innerRange: spec.slice("workspace:".length) || "*", workspace: true };
  if (spec.startsWith("link:") || spec.startsWith("portal:")) return { innerRange: "*", workspace: true };
  return { innerRange: spec, workspace: false };
}

interface PartialVersion {
  /** Components as written; null = wildcard/missing. */
  parts: (number | null)[];
  /** How many leading components were actually specified (0 = `*`). */
  specified: number;
  pre: (string | number)[];
}

function parsePartial(text: string): PartialVersion | null {
  const m = text.trim().replace(/^v/, "").match(/^([0-9xX*]+(?:\.[0-9xX*]+){0,2})(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/);
  if (!m) return null;
  const raw = m[1]!.split(".");
  const parts: (number | null)[] = raw.map((p) => (/^[xX*]$/.test(p) ? null : Number(p)));
  let specified = parts.findIndex((p) => p === null);
  if (specified === -1) specified = parts.length;
  return { parts, specified, pre: m[2] ? m[2].split(".").map((p) => (/^\d+$/.test(p) ? Number(p) : p)) : [] };
}

function filled(p: PartialVersion): SemVer {
  return { nums: [p.parts[0] ?? 0, p.parts[1] ?? 0, p.parts[2] ?? 0], pre: p.pre };
}

/** Version with component `idx` incremented and lower components zeroed (exclusive upper bound). */
function bumped(p: PartialVersion, idx: number): SemVer {
  const nums: [number, number, number] = [p.parts[0] ?? 0, p.parts[1] ?? 0, p.parts[2] ?? 0];
  nums[idx] = nums[idx]! + 1;
  for (let i = idx + 1; i < 3; i++) nums[i] = 0;
  return { nums, pre: [] };
}

function satisfiesComparator(version: SemVer, token: string): boolean {
  const m = token.match(/^(>=|<=|>|<|=|\^|~)?(.+)$/);
  if (!m) return false;
  const op = m[1] ?? "";
  const partial = parsePartial(m[2]!);
  if (!partial) return false; // non-semver spec (git URL, tarball, dist-tag, …)
  if (partial.specified === 0) return op !== ">" && op !== "<";
  const lower = filled(partial);
  const cmp = compareSemVer(version, lower);
  switch (op) {
    case "":
    case "=":
      if (partial.specified === 3) return cmp === 0;
      return partial.parts.slice(0, partial.specified).every((p, i) => version.nums[i] === p);
    case "^": {
      // Upper bound increments the leftmost non-zero specified component;
      // if all specified components are zero, the last specified one.
      let idx = partial.parts.slice(0, partial.specified).findIndex((p) => (p ?? 0) > 0);
      if (idx === -1) idx = partial.specified - 1;
      return cmp >= 0 && compareSemVer(version, bumped(partial, idx)) < 0;
    }
    case "~":
      return cmp >= 0 && compareSemVer(version, bumped(partial, partial.specified === 1 ? 0 : 1)) < 0;
    case ">=":
      return cmp >= 0;
    case "<":
      return cmp < 0;
    case ">":
      return partial.specified === 3 ? cmp > 0 : compareSemVer(version, bumped(partial, partial.specified - 1)) >= 0;
    case "<=":
      return partial.specified === 3 ? cmp <= 0 : compareSemVer(version, bumped(partial, partial.specified - 1)) < 0;
    default:
      return false;
  }
}

/**
 * Minimal semver range check: `^`, `~`, `>=`, `<=`, `>`, `<`, `=`, exact,
 * x-ranges (`1.x`, `1.2.x`, `*`), space/comma AND, `||` OR, hyphen ranges,
 * and `npm:`/`workspace:` spec prefixes. Prereleases order per semver, but
 * npm's prerelease-gating rule is not applied. Non-semver specs never satisfy.
 */
export function satisfiesRange(version: string, range: string): boolean {
  const v = parseSemVer(version);
  if (!v || !range.trim()) return false;
  const { innerRange } = parseDeclaredSpec(range);
  if (innerRange === "*" || innerRange === "latest") return true;
  return innerRange.split("||").some((alt) => {
    const trimmed = alt.trim();
    const hyphen = trimmed.match(/^(\S+)\s+-\s+(\S+)$/);
    if (hyphen) {
      const lo = parsePartial(hyphen[1]!);
      const hi = parsePartial(hyphen[2]!);
      if (!lo || !hi) return false;
      if (lo.specified > 0 && compareSemVer(v, filled(lo)) < 0) return false;
      if (hi.specified === 0) return true;
      return hi.specified === 3
        ? compareSemVer(v, filled(hi)) <= 0
        : compareSemVer(v, bumped(hi, hi.specified - 1)) < 0;
    }
    const tokens = trimmed.replace(/(>=|<=|>|<|=|\^|~)\s+/g, "$1").split(/[\s,]+/).filter(Boolean);
    return tokens.length > 0 && tokens.every((t) => satisfiesComparator(v, t));
  });
}

export interface ParsedDeps {
  deps: DepInfo[];
  hasLockfile: boolean;
  lockfiles: string[];
  installScripts: { hook: string; cmd: string }[];
  packageJsonInvalid: boolean;
  hasPackageJson: boolean;
}

interface DeclaredDep {
  /** Name as declared (the alias, for `npm:` specs). */
  name: string;
  range: string;
  innerRange: string;
  realName: string;
  workspace: boolean;
  source: string;
}

const DEP_FIELDS = ["dependencies", "devDependencies", "peerDependencies", "optionalDependencies"];

export async function parseDependencies(root: string, relFiles: Set<string>): Promise<ParsedDeps> {
  const out: ParsedDeps = { deps: [], hasLockfile: false, lockfiles: [], installScripts: [], packageJsonInvalid: false, hasPackageJson: relFiles.has("package.json") };
  // Lockfile entries, keyed name@version so distinct versions are all kept.
  // A direct and a transitive entry at the same name@version merge into one
  // direct entry; distinct versions never merge.
  const byKey = new Map<string, DepInfo>();
  const add = (d: DepInfo) => {
    const key = `${d.name}@${d.version ?? ""}`;
    const prev = byKey.get(key);
    if (!prev) {
      byKey.set(key, d);
      return;
    }
    byKey.set(key, {
      ...prev,
      direct: prev.direct || d.direct,
      range: d.direct ? d.range ?? prev.range : prev.range ?? d.range,
      source: prev.source === "package.json" ? d.source : d.direct && !prev.direct ? d.source : prev.source,
      alias: d.direct ? d.alias ?? prev.alias : prev.alias ?? d.alias,
      // Only stays "workspace" if every merged copy is internal; a registry
      // copy at the same version must still be checked.
      workspace: prev.workspace && d.workspace ? true : undefined,
    });
  };

  // Declared direct deps are held back as placeholders: a lockfile-resolved
  // version replaces the range-base placeholder instead of duplicating it.
  // Placeholders materialize at the end only if no lockfile resolved them.
  const declared = new Map<string, DeclaredDep>();
  const resolvedDeclared = new Set<string>();
  const declare = (name: string, range: string, source: string, authoritative = false) => {
    const prev = declared.get(name);
    if (prev && !authoritative) return;
    const spec = parseDeclaredSpec(range);
    declared.set(name, {
      name,
      range,
      innerRange: spec.innerRange,
      realName: spec.realName ?? name,
      workspace: spec.workspace,
      source: prev?.source ?? source,
    });
  };

  if (out.hasPackageJson) {
    try {
      const pkg = JSON.parse(await readFile(path.join(root, "package.json"), "utf8")) as Record<string, unknown>;
      for (const field of DEP_FIELDS) {
        const section = pkg[field];
        if (section && typeof section === "object") {
          for (const [name, version] of Object.entries(section as Record<string, unknown>)) {
            if (typeof version === "string") declare(name, version, "package.json");
          }
        }
      }
      const scripts = pkg.scripts;
      if (scripts && typeof scripts === "object") {
        for (const hook of ["preinstall", "install", "postinstall", "prepare"]) {
          const cmd = (scripts as Record<string, unknown>)[hook];
          if (typeof cmd === "string" && cmd.trim()) out.installScripts.push({ hook, cmd });
        }
      }
    } catch {
      out.packageJsonInvalid = true;
    }
  }

  // pnpm/yarn/bun lockfiles carry no install path, so directness is inferred:
  // a declared name with a single locked version is direct; with several
  // versions, only the one(s) satisfying the declared range are direct.
  const addInferred = (raw: { name: string; version: string }[], lock: string) => {
    const unique = new Map<string, { name: string; version: string }>();
    for (const e of raw) unique.set(`${e.name}@${e.version}`, e);
    const versionsByName = new Map<string, Set<string>>();
    for (const e of unique.values()) {
      if (!versionsByName.has(e.name)) versionsByName.set(e.name, new Set());
      versionsByName.get(e.name)!.add(e.version);
    }
    const byRealName = new Map<string, DeclaredDep>();
    for (const d of declared.values()) if (d.realName !== d.name) byRealName.set(d.realName, d);
    for (const e of unique.values()) {
      const decl = declared.get(e.name) ?? byRealName.get(e.name);
      const direct = !!decl && (versionsByName.get(e.name)!.size <= 1 || satisfiesRange(e.version, decl.innerRange));
      if (direct) resolvedDeclared.add(decl.name);
      add({
        // A direct alias entry is reported under its real package name.
        name: direct && decl ? decl.realName : e.name,
        version: e.version,
        range: direct && decl ? decl.range : undefined,
        direct,
        source: lock,
        alias: direct && decl && decl.name !== decl.realName ? decl.name : undefined,
        workspace: direct && decl?.workspace ? true : undefined,
      });
    }
  };

  const lockCandidates = ["package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock", "bun.lockb"];
  for (const lock of lockCandidates) {
    if (!relFiles.has(lock)) continue;
    out.hasLockfile = true;
    out.lockfiles.push(lock);
    if (lock === "bun.lockb") continue; // binary; presence only
    let content: string;
    try { content = await readFile(path.join(root, lock), "utf8"); } catch { continue; }
    if (lock === "package-lock.json") {
      try {
        const parsed = JSON.parse(content) as Record<string, any>;
        if (parsed.packages && typeof parsed.packages === "object") {
          const packages = parsed.packages as Record<string, any>;
          // The lockfile root entry is the authoritative direct set; it is
          // merged over package.json (lock ranges win, extra package.json
          // declarations are kept as unresolved placeholders).
          const rootEntry = packages[""];
          if (rootEntry && typeof rootEntry === "object") {
            for (const field of DEP_FIELDS) {
              const section = rootEntry[field];
              if (section && typeof section === "object") {
                for (const [name, range] of Object.entries(section as Record<string, unknown>)) {
                  if (typeof range === "string") declare(name, range, lock, true);
                }
              }
            }
          }
          // Entries outside node_modules/ are workspace members, not deps.
          const members = new Map<string, { name: string | null; version: string | null }>();
          for (const [p, info] of Object.entries(packages)) {
            if (!p || p.split("/").includes("node_modules")) continue;
            members.set(p, {
              name: info?.name ? String(info.name) : null,
              version: info?.version ? String(info.version) : null,
            });
          }
          for (const [p, info] of Object.entries(packages)) {
            if (!p || !p.split("/").includes("node_modules")) continue;
            // Direct only at exactly node_modules/<declaredName> (scope and
            // alias included); anything nested is transitive, even when the
            // same package is also a direct dep at the top level.
            const top = p.match(/^node_modules\/((?:@[^/]+\/)?[^/]+)$/);
            const candidate = top?.[1];
            const target = typeof info?.resolved === "string"
              ? members.get(info.resolved.replace(/^\.\//, ""))
              : undefined;
            const isLink = info?.link === true || target !== undefined;
            const name = info?.name ? String(info.name) : target?.name ?? p.split("node_modules/").pop()!;
            const version = info?.version ? String(info.version) : target?.version ?? null;
            if (!version && !isLink) continue;
            const decl = candidate ? declared.get(candidate) : undefined;
            const direct = !!top && !!decl;
            if (direct) resolvedDeclared.add(candidate!);
            add({
              name,
              version,
              range: direct ? decl!.range : undefined,
              direct,
              source: lock,
              alias: candidate && candidate !== name ? candidate : undefined,
              workspace: isLink ? true : undefined,
            });
          }
          // Workspace dep declared at the root but with no link entry in the
          // lockfile: resolve it from its member entry.
          for (const decl of declared.values()) {
            if (resolvedDeclared.has(decl.name)) continue;
            const member = [...members.values()].find((m) => m.name === decl.name || m.name === decl.realName);
            if (member?.name && (decl.workspace || (member.version !== null && satisfiesRange(member.version, decl.innerRange)))) {
              resolvedDeclared.add(decl.name);
              add({
                name: member.name,
                version: member.version,
                range: decl.range,
                direct: true,
                source: lock,
                alias: decl.name !== member.name ? decl.name : undefined,
                workspace: true,
              });
            }
          }
        }
        // lockfileVersion 1 tree (also the legacy section in v2): only the
        // top level can be direct; nested copies are always transitive.
        const walkV1 = (depsObj: Record<string, any> | undefined, depth: number) => {
          if (!depsObj) return;
          for (const [key, info] of Object.entries(depsObj)) {
            if (info?.version) {
              const rawVersion = String(info.version);
              const spec = parseDeclaredSpec(rawVersion);
              const isSpec = rawVersion.startsWith("npm:") || spec.workspace;
              const decl = depth === 0 ? declared.get(key) : undefined;
              const direct = depth === 0 && !!decl;
              if (direct) resolvedDeclared.add(key);
              const name = info.name ? String(info.name) : spec.realName ?? key;
              add({
                name,
                version: isSpec ? cleanVersion(spec.innerRange) : rawVersion,
                range: direct ? decl!.range : undefined,
                direct,
                source: lock,
                alias: key !== name ? key : undefined,
                workspace: spec.workspace ? true : undefined,
              });
            }
            walkV1(info?.dependencies, depth + 1);
          }
        };
        walkV1(parsed.dependencies, 0);
      } catch { /* malformed lockfile: direct deps still known */ }
    } else if (lock === "pnpm-lock.yaml") {
      const raw: { name: string; version: string }[] = [];
      for (const m of content.matchAll(/^\s{2}'?\/?((?:@[^/'\s]+\/)?[^/'\s@]+)@(\d+\.\d+\.\d+[^:'\s]*)'?:/gm)) {
        raw.push({ name: m[1]!, version: m[2]! });
      }
      for (const m of content.matchAll(/^\s{2}((?:@[^/\s]+\/)?[^/\s@]+)@(\d+\.\d+\.\d+[^:\s]*):/gm)) {
        raw.push({ name: m[1]!, version: m[2]! });
      }
      addInferred(raw, lock);
    } else if (lock === "yarn.lock") {
      const raw: { name: string; version: string }[] = [];
      for (const block of content.split(/\n\n+/)) {
        const head = block.match(/^"?((?:@[^/"@]+\/)?[^/"@\s]+)@/m);
        const ver = block.match(/^\s+version:?\s+"?([^"\s]+)"?/m);
        if (head && ver) raw.push({ name: head[1]!, version: ver[1]! });
      }
      addInferred(raw, lock);
    } else if (lock === "bun.lock") {
      const raw: { name: string; version: string }[] = [];
      for (const m of content.matchAll(/"((?:@[^/"]+\/)?[^/"@]+)@(\d+\.\d+\.\d+[^"]*)"/g)) {
        raw.push({ name: m[1]!, version: m[2]! });
      }
      addInferred(raw, lock);
    }
  }

  // Materialize declared deps no lockfile resolved (no lockfile at all, a
  // dep missing from the lock, or — for inferred lockfiles — no locked
  // version satisfying the declared range). Kept distinct from a transitive
  // lock entry at the same name@version rather than merged into it.
  const deps = [...byKey.values()];
  const seen = new Set(deps.map((d) => `${d.name}@${d.version ?? ""}@${d.direct}`));
  for (const decl of declared.values()) {
    if (resolvedDeclared.has(decl.name)) continue;
    const placeholder: DepInfo = {
      name: decl.realName,
      version: decl.workspace ? null : cleanVersion(decl.innerRange) ?? cleanVersion(decl.range),
      range: decl.range,
      direct: true,
      source: decl.source,
      alias: decl.name !== decl.realName ? decl.name : undefined,
      workspace: decl.workspace ? true : undefined,
    };
    const key = `${placeholder.name}@${placeholder.version ?? ""}@true`;
    if (seen.has(key)) continue;
    seen.add(key);
    deps.push(placeholder);
  }
  out.deps = deps;
  return out;
}

function mkFinding(p: Partial<Finding> & Pick<Finding, "ruleId" | "severity" | "title" | "message" | "fix">): Finding {
  return {
    id: "", confidence: "high", category: "dependencies", file: "package.json", ...p,
  } as Finding;
}

export function riskyDepFindings(parsed: ParsedDeps, disabled: Set<string>): Finding[] {
  const out: Finding[] = [];
  if (parsed.packageJsonInvalid && !disabled.has("package-json-invalid")) {
    out.push(mkFinding({
      ruleId: "package-json-invalid", severity: "low", confidence: "confirmed", category: "project",
      title: "package.json غير صالح",
      message: "الملف مش JSON صالح، فمعرفناش نفحص الاعتماديات المباشرة.",
      fix: "صلّح صيغة package.json وتأكد إنه JSON سليم.",
    }));
  }
  for (const risky of RISKY_DEPS) {
    if (disabled.has("risky-dependency")) break;
    // Internal workspace packages are not the registry package of that name.
    // Direct copies first so the single finding is labelled correctly when a
    // package is present both directly and transitively.
    const matches = parsed.deps
      .filter((d) => d.name === risky.name && !d.workspace)
      .sort((a, b) => Number(b.direct) - Number(a.direct));
    for (const dep of matches) {
      if (risky.fixedIn && dep.version && compareVersions(dep.version, risky.fixedIn) >= 0) continue;
      if (risky.fixedIn && !dep.version) continue; // no evidence of a vulnerable version
      out.push(mkFinding({
        ruleId: "risky-dependency", severity: risky.severity,
        confidence: dep.source === "package.json" ? "medium" : "high",
        file: dep.source,
        title: `اعتمادية خطرة أو قديمة: ${risky.name}${dep.direct ? "" : " (غير مباشرة)"}`,
        message: `${risky.note} (المثبت: ${dep.version ?? dep.range}${risky.fixedIn ? `، والإصلاح من ${risky.fixedIn}` : ""}، المصدر: ${dep.source})`,
        fix: risky.fixedIn
          ? `حدّث ${risky.name} إلى ${risky.fixedIn} أو أحدث وجرّب المشروع بعد التحديث.`
          : `استبدل ${risky.name} ببديل مدعوم وحديث.`,
        references: [`https://www.npmjs.com/package/${risky.name}`],
      }));
      break; // one finding per risky package
    }
  }
  if (!disabled.has("install-script")) {
    for (const s of parsed.installScripts) {
      out.push(mkFinding({
        ruleId: "install-script", severity: "info", confidence: "confirmed",
        title: `سكربت تثبيت تلقائي (${s.hook})`,
        message: `المشروع بينفذ أمر تلقائيًا وقت التثبيت: ${redact(s.cmd).slice(0, 80)} — راجعه قبل ما تثبت المشروع عندك.`,
        fix: "تأكد إن السكربت ضروري ومفهوم، وشيله لو مش لازم.",
      }));
    }
  }
  const direct = parsed.deps.filter((d) => d.direct);
  if (direct.length > 0 && !parsed.hasLockfile && !disabled.has("no-lockfile")) {
    out.push(mkFinding({
      ruleId: "no-lockfile", severity: "info", confidence: "confirmed",
      title: "مفيش ملف قفل اعتماديات (lockfile)",
      message: "من غير lockfile، كل تثبيت ممكن يجيب إصدارات مختلفة، وده بيصعّب تتبع الثغرات.",
      fix: "ارفع package-lock.json (أو pnpm-lock.yaml / yarn.lock / bun.lock) مع المشروع.",
    }));
  }
  return out;
}

/** OSV.dev batch query. Network failure => warning, never a false claim. Results cached 24h in tmp. */
export async function osvFindings(
  parsed: ParsedDeps,
  opts: { fetchImpl?: typeof fetch; disabled: Set<string> },
): Promise<{ findings: Finding[]; warnings: string[] }> {
  const warnings: string[] = [];
  if (opts.disabled.has("vulnerable-dependency")) return { findings: [], warnings };
  // One query per name@version (a direct placeholder can coexist with a
  // transitive lock entry at the same version); workspace packages are
  // internal and must not be looked up as registry packages.
  const queryableByKey = new Map<string, DepInfo>();
  for (const d of parsed.deps) {
    if (!d.version || d.workspace || !/^\d+\.\d+\.\d+/.test(d.version)) continue;
    const key = `${d.name}@${d.version}`;
    const prev = queryableByKey.get(key);
    if (!prev || (d.direct && !prev.direct)) queryableByKey.set(key, d);
  }
  const queryable = [...queryableByKey.values()];
  if (queryable.length === 0) return { findings: [], warnings };
  const doFetch = opts.fetchImpl ?? fetch;

  const cacheKey = createHash("sha256").update(queryable.map((d) => `${d.name}@${d.version}`).sort().join(",")).digest("hex").slice(0, 16);
  const cacheFile = path.join(tmpdir(), `oss-scanner-osv-${cacheKey}.json`);
  type OsvResult = { vulns?: { id: string; summary?: string; severity?: { type: string; score: string }[]; database_specific?: { severity?: string } }[] };
  let results: OsvResult[] | null = null;
  let fetchedAt = new Date().toISOString();
  try {
    const cached = JSON.parse(await readFile(cacheFile, "utf8")) as { at: number; results: OsvResult[] };
    if (Date.now() - cached.at < 24 * 3600 * 1000 && Array.isArray(cached.results) && cached.results.length === queryable.length) { results = cached.results; fetchedAt = new Date(cached.at).toISOString(); }
  } catch { /* no cache */ }

  if (!results) {
    try {
      // OSV querybatch caps at 1000 queries; chunk and require aligned results.
      results = [];
      for (let i = 0; i < queryable.length; i += 500) {
        const chunk = queryable.slice(i, i + 500);
        const res = await doFetch("https://api.osv.dev/v1/querybatch", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            queries: chunk.map((d) => ({ package: { name: d.name, ecosystem: "npm" }, version: d.version })),
          }),
          signal: AbortSignal.timeout(15_000),
        });
        if (!res.ok) throw new Error(`OSV HTTP ${res.status}`);
        const data = (await res.json()) as { results?: OsvResult[] };
        if (!Array.isArray(data.results) || data.results.length !== chunk.length) {
          throw new Error("OSV response length mismatch");
        }
        results.push(...data.results);
      }
      await writeFile(cacheFile, JSON.stringify({ at: Date.now(), results }), "utf8").catch(() => undefined);
    } catch (err) {
      warnings.push(`تعذر الاستعلام من OSV.dev (${redact(err instanceof Error ? err.message : "network")}) — فحص الثغرات المعروفة اتخطى، النتائج الباقية سليمة.`);
      return { findings: [], warnings };
    }
  }

  const findings: Finding[] = [];
  results.forEach((r, i) => {
    const dep = queryable[i]!;
    for (const vuln of r.vulns ?? []) {
      const sevText = (vuln.database_specific?.severity ?? "").toLowerCase();
      const severity: Severity =
        sevText === "critical" ? "critical" : sevText === "high" ? "high" :
        sevText === "moderate" || sevText === "medium" ? "medium" : sevText === "low" ? "low" : "high";
      findings.push(mkFinding({
        ruleId: "vulnerable-dependency", severity, confidence: "confirmed",
        file: dep.source,
        title: `ثغرة معروفة في ${dep.name}@${dep.version}: ${vuln.id}`,
        message: `${vuln.summary ?? "ثغرة مسجلة في OSV"} (المصدر: OSV.dev، بيانات بتاريخ ${fetchedAt.slice(0, 10)}${dep.direct ? "" : "، اعتمادية غير مباشرة"})`,
        fix: `حدّث ${dep.name} لإصدار مصلّح حسب إرشاد ${vuln.id}، وجرّب المشروع بعد التحديث.`,
        references: [`https://osv.dev/vulnerability/${vuln.id}`],
      }));
    }
  });
  return { findings, warnings };
}
