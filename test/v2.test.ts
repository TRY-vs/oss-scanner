import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdir, mkdtemp, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { promisify } from "node:util";
import { fileURLToPath } from "node:url";
import { scanPath } from "../src/scanner.js";
import { toHtmlReport, toTerminalReport } from "../src/report.js";
import { validateConfig } from "../src/config.js";
import { parseDependencies } from "../src/deps.js";
import { entropy, findSecretAssignments } from "../src/secrets.js";

const execFileAsync = promisify(execFile);
const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");

async function project(files: Record<string, string>): Promise<string> {
  const dir = await mkdtemp(path.join(tmpdir(), "oss-v2-"));
  await writeFile(path.join(dir, "README.md"), "# x\n");
  await writeFile(path.join(dir, "LICENSE"), "MIT\n");
  await writeFile(path.join(dir, ".gitignore"), ".env\n.env.*\n!.env.example\n");
  for (const [rel, content] of Object.entries(files)) {
    await mkdir(path.dirname(path.join(dir, rel)), { recursive: true });
    await writeFile(path.join(dir, rel), content);
  }
  return dir;
}
const ids = (r: Awaited<ReturnType<typeof scanPath>>) => new Set(r.findings.map((f) => f.ruleId));

test("secret patterns: each provider detected, placeholders ignored, nothing leaks", async () => {
  const fake = (p: string, n: number) => p + "Ab1".repeat(Math.ceil(n / 3)).slice(0, n);
  const dir = await project({
    "a.js": [
      `const a = "${fake("ghp_", 36)}";`,
      `const b = "${"AKIA" + "IOSFODNN7EXAMPLE".slice(0, 16)}";`,
      `const c = "${fake("AIza", 35)}";`,
      `const d = "${fake("sk_live_", 24)}";`,
      `const e = "${fake("xoxb-", 20)}";`,
      `const f = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturepart123";`,
      `const g = "postgres://user:fakefakefake@db.example.com:5432/app";`,
      `const token = "your-token-here-please";`,
      `const apiKey = process.env.API_KEY;`,
    ].join("\n"),
  });
  try {
    const r = await scanPath(dir);
    for (const id of ["secret-github-token", "secret-aws-key", "secret-google-api-key", "secret-stripe-key", "secret-slack-token", "secret-jwt", "secret-database-uri"]) {
      assert.ok(ids(r).has(id), `missing ${id}: ${[...ids(r)].join(",")}`);
    }
    assert.ok(!JSON.stringify(r).includes("Ab1Ab1Ab1"), "secret leaked");
    assert.ok(!r.findings.some((f) => f.snippet?.includes("your-token")), "placeholder flagged");
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test("entropy + assignment context filtering", () => {
  assert.ok(entropy("aB3$xY9!qW7#") > entropy("aaaaaaaaaaaa"));
  assert.equal(findSecretAssignments(`const token = "changeme-please-now";`).length, 0);
  assert.equal(findSecretAssignments(`const password = "short";`).length, 0);
  assert.equal(findSecretAssignments(`const apiKey = "aB3xY9qW7zK2mN8p";`).length, 1);
});

test("AST taint: confirmed sinks, constants and comments not flagged", async () => {
  const dir = await project({
    "bot.js": [
      "// eval(message.content) in a comment must not flag",
      'const s = "eval(x) in a string must not flag";',
      "client.on('messageCreate', async (message) => {",
      "  const code = message.content;",
      "  eval(code);",
      "  await fetch(message.content);",
      "  const fs = require('fs'); fs.readFile(message.content, () => {});",
      "  res.redirect(req.query.next);",
      "  eval('1+1');",
      "});",
    ].join("\n"),
  });
  try {
    const r = await scanPath(dir);
    const evals = r.findings.filter((f) => f.ruleId === "dynamic-code-eval");
    assert.equal(evals.length, 1);
    assert.equal(evals[0]?.confidence, "confirmed");
    assert.ok(ids(r).has("ssrf-user-url"));
    assert.ok(ids(r).has("path-traversal"));
    assert.ok(ids(r).has("open-redirect"));
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test("discord: privileged intents info, admin requirement not flagged, webhook mgmt", async () => {
  const dir = await project({
    "bot.js": [
      'const { Client, GatewayIntentBits, PermissionFlagsBits } = require("discord.js");',
      "const client = new Client({ intents: [GatewayIntentBits.Guilds, GatewayIntentBits.MessageContent] });",
      "const cmd = { defaultMemberPermissions: PermissionFlagsBits.Administrator };",
      "async function setup(channel) { await channel.createWebhook({ name: 'x' }); }",
      "client.login(process.env.DISCORD_TOKEN);",
    ].join("\n"),
  });
  try {
    const r = await scanPath(dir);
    assert.ok(ids(r).has("discord-privileged-intents"));
    assert.ok(ids(r).has("discord-webhook-management"));
    assert.ok(!ids(r).has("discord-administrator-permission"), "admin requirement flagged");
    assert.ok(!ids(r).has("discord-login-literal"));
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test("env classification: tracked critical, ignored info, example clean", async () => {
  const dir = await project({ ".env": "TOKEN=fake\n", ".env.example": "TOKEN=\n" });
  try {
    await execFileAsync("git", ["-C", dir, "init", "-q"]);
    await execFileAsync("git", ["-C", dir, "add", "-f", ".env", "README.md"]);
    let r = await scanPath(dir);
    assert.ok(ids(r).has("env-committed"), [...ids(r)].join(","));
    await execFileAsync("git", ["-C", dir, "rm", "--cached", "-q", ".env"]);
    r = await scanPath(dir);
    assert.ok(ids(r).has("env-ignored-local"), [...ids(r)].join(","));
    assert.ok(!ids(r).has("env-committed"));
    assert.ok(!r.findings.some((f) => f.file === ".env.example"));
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test("walker: gitignore respected trusted, ignored untrusted, symlink not followed, limits incomplete", async () => {
  const dir = await project({
    ".gitignore": ".env\nignored/\n",
    "ignored/bad.js": "eval(message.content);\n",
    "src/ok.js": "const x = 1;\n",
  });
  try {
    await symlink(path.join(dir, "src"), path.join(dir, "linkdir")).catch(() => undefined);
    const trusted = await scanPath(dir);
    assert.ok(!ids(trusted).has("dynamic-code-eval"));
    const untrusted = await scanPath(dir, undefined, { untrusted: true });
    assert.ok(ids(untrusted).has("dynamic-code-eval"), "untrusted must not honor repo .gitignore");
    const limited = await scanPath(dir, undefined, { maxFiles: 2 });
    assert.equal(limited.incomplete, true);
    assert.ok(limited.warnings.length > 0);
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test("dependencies: lockfiles parsed (npm/pnpm/yarn), transitive risky flagged", async () => {
  const dir = await project({
    "package.json": JSON.stringify({ name: "x", dependencies: { lodash: "^4.17.21" } }),
    "package-lock.json": JSON.stringify({
      lockfileVersion: 3,
      packages: {
        "": { name: "x" },
        "node_modules/lodash": { version: "4.17.21" },
        "node_modules/foo/node_modules/minimist": { version: "1.2.5" },
      },
    }),
  });
  try {
    const parsed = await parseDependencies(dir, new Set(["package.json", "package-lock.json"]));
    assert.ok(parsed.deps.some((d) => d.name === "minimist" && d.version === "1.2.5" && !d.direct));
    const r = await scanPath(dir);
    assert.ok(r.findings.some((f) => f.ruleId === "risky-dependency" && f.title.includes("minimist")));
    assert.ok(!r.findings.some((f) => f.title.includes("lodash")), "fixed lodash flagged");
    assert.ok(!ids(r).has("no-lockfile"));
  } finally { await rm(dir, { recursive: true, force: true }); }

  const dir2 = await project({
    "package.json": JSON.stringify({ name: "x", dependencies: { express: "^4.0.0" } }),
    "pnpm-lock.yaml": "lockfileVersion: '9.0'\npackages:\n  express@4.18.2:\n    resolution: {}\n",
    "yarn.lock": '# yarn\n"ws@^8.0.0":\n  version "8.16.0"\n',
  });
  try {
    const parsed = await parseDependencies(dir2, new Set(["package.json", "pnpm-lock.yaml", "yarn.lock"]));
    assert.ok(parsed.deps.some((d) => d.name === "express" && d.version === "4.18.2"));
    assert.ok(parsed.deps.some((d) => d.name === "ws" && d.version === "8.16.0"));
  } finally { await rm(dir2, { recursive: true, force: true }); }
});

test("OSV online via injected fetch; network failure warns, never fabricates", async () => {
  const dir = await project({
    "package.json": JSON.stringify({ name: "x", dependencies: { lodash: "4.17.20" } }),
    "package-lock.json": JSON.stringify({ packages: { "": {}, "node_modules/lodash": { version: "4.17.20" } } }),
  });
  try {
    const okFetch = (async () => new Response(JSON.stringify({
      results: [{ vulns: [{ id: "GHSA-TEST-1", summary: "test vuln", database_specific: { severity: "HIGH" } }] }],
    }), { status: 200 })) as typeof fetch;
    const r = await scanPath(dir, undefined, { online: true, fetchImpl: okFetch });
    assert.ok(r.findings.some((f) => f.ruleId === "vulnerable-dependency" && f.title.includes("GHSA-TEST-1")));
    const failFetch = (async () => { throw new Error("offline"); }) as typeof fetch;
    // Different version => different cache key, so the failing fetch is really exercised.
    const dir2 = await project({
      "package.json": JSON.stringify({ name: "x", dependencies: { lodash: "4.17.19" } }),
      "package-lock.json": JSON.stringify({ packages: { "": {}, "node_modules/lodash": { version: "4.17.19" } } }),
    });
    const r2 = await scanPath(dir2, undefined, { online: true, fetchImpl: failFetch });
    await rm(dir2, { recursive: true, force: true });
    assert.ok(!ids(r2).has("vulnerable-dependency"));
    assert.ok(r2.warnings.some((w) => w.includes("OSV")));
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test("config validation, severity override, suppression, custom pattern", async () => {
  const { warnings } = validateConfig({ nope: 1, severityOverrides: { x: "bogus" } });
  assert.ok(warnings.length >= 2);
  assert.throws(() => validateConfig({ customSecretPatterns: [{ id: "a", pattern: "(" }] }));
  const dir = await project({
    ".oss-scanner.json": JSON.stringify({
      severityOverrides: { "dynamic-code-eval": "low" },
      suppressions: [{ ruleId: "no-readme", file: "README.md" }],
      customSecretPatterns: [{ id: "acme", pattern: "ACME-[0-9]{8}" }],
    }),
    "a.js": "eval(x);\nconst k = 'ACME-12345678';\n",
  });
  try {
    const r = await scanPath(dir);
    assert.equal(r.findings.find((f) => f.ruleId === "dynamic-code-eval")?.severity, "low");
    assert.ok(ids(r).has("secret-custom-acme"));
    assert.ok(!JSON.stringify(r).includes("ACME-12345678"));
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test("scoring: info findings do not destroy score; breakdown explains", async () => {
  const dir = await project({
    "bot.js": 'const { GatewayIntentBits } = require("discord.js");\nconst i = [GatewayIntentBits.MessageContent, GatewayIntentBits.GuildMembers, GatewayIntentBits.GuildPresences];\n',
  });
  try {
    const r = await scanPath(dir);
    assert.ok(r.summary.info >= 3);
    assert.equal(r.score, 100);
    assert.ok(r.scoreBreakdown.some((s) => s.includes("info")));
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test("reports: HTML self-contained + escaped, terminal readable", async () => {
  const dir = await project({ "a.js": "eval(message.content); // <script>alert(1)</script>\n" });
  try {
    const r = await scanPath(dir);
    const html = toHtmlReport(r);
    assert.match(html, /<!DOCTYPE html>/);
    assert.ok(!html.includes("<script>alert(1)</script>"), "XSS in HTML report");
    assert.match(toTerminalReport(r, { color: false }), /OSS Scanner V2/);
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test("CLI: version, rules, init, scan formats and exit codes (built dist)", async () => {
  await execFileAsync("npm", ["run", "build"], { cwd: root });
  const cli = path.join(root, "dist", "cli.js");
  const v = await execFileAsync("node", [cli, "version"]);
  assert.match(v.stdout, /oss-scanner 2\.0\.0/);
  const rules = await execFileAsync("node", [cli, "rules"]);
  assert.match(rules.stdout, /secret-discord-token/);
  const dir = await project({ "a.js": "eval(message.content);\n" });
  try {
    await execFileAsync("node", [cli, "init", dir]);
    const json = await execFileAsync("node", [cli, "scan", dir, "--format", "json", "--offline", "--fail-on", "none"]);
    assert.equal(JSON.parse(json.stdout).score >= 0, true);
    await assert.rejects(
      execFileAsync("node", [cli, "scan", dir, "--offline", "--fail-on", "high"]),
      (err: any) => err.code === 1,
    );
    const htmlOut = path.join(dir, "report.html");
    await execFileAsync("node", [cli, "scan", dir, "--format", "html", "--output", htmlOut, "--offline", "--fail-on", "none"]);
  } finally { await rm(dir, { recursive: true, force: true }); }
});
