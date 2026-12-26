import assert from "node:assert/strict";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { isGitHubUrl, redact, scanPath } from "../src/scanner.js";
import { toJsonReport, toMarkdownReport } from "../src/report.js";

const fixtures = path.join(path.dirname(fileURLToPath(import.meta.url)), "fixtures");

test("vulnerable fixture triggers the expected rules", async () => {
  const result = await scanPath(path.join(fixtures, "vulnerable"));
  const ids = new Set(result.findings.map((f) => f.ruleId));
  for (const expected of [
    "secret-discord-token",
    "secret-openai-key",
    "env-untracked",
    "gitignore-env",
    "discord-selfbot",
    "dynamic-code-eval",
    "child-process-input",
    "sql-string-concat",
    "discord-everyone-abuse",
    "risky-dependency",
    "no-license",
    "no-readme",
  ]) {
    assert.ok(ids.has(expected), `missing rule ${expected}; got ${[...ids].join(", ")}`);
  }
  assert.ok(result.summary.critical >= 3);
  assert.ok(result.score < 50);
  const tokenFinding = result.findings.find((f) => f.ruleId === "secret-discord-token");
  assert.equal(tokenFinding?.file, "src/bot.js");
  assert.ok((tokenFinding?.line ?? 0) > 1);
});

test("clean fixture has no findings", async () => {
  const result = await scanPath(path.join(fixtures, "clean"));
  assert.deepEqual(result.findings, []);
  assert.equal(result.score, 100);
});

test("reports are Arabic markdown / valid JSON and never leak secrets", async () => {
  const result = await scanPath(path.join(fixtures, "vulnerable"));
  const md = toMarkdownReport(result);
  assert.match(md, /تقرير فحص الأمان/);
  assert.match(md, /الإصلاح:/);
  assert.ok(!md.includes("fakefakefakefakefakefakefake12"), "token leaked into report");
  const json = JSON.parse(toJsonReport(result)) as typeof result;
  assert.equal(json.score, result.score);
  assert.ok(!JSON.stringify(json).includes("sk-fakefake"), "api key leaked into JSON");
});

test("redact hides secret values", () => {
  const fake = ["MTIzNDU2Nzg5MDEyMzQ1Njc4OQ", "Gabcde", "fake".repeat(7) + "12"].join(".");
  const line = `const token = "${fake}";`;
  const out = redact(line);
  assert.ok(!out.includes("fakefake"));
  assert.match(out, /REDACTED/);
});

test("inline ignore directive suppresses a finding", async () => {
  const dir = await mkdtemp(path.join(tmpdir(), "oss-scanner-test-"));
  try {
    await writeFile(path.join(dir, "README.md"), "# x\n");
    await writeFile(path.join(dir, "LICENSE"), "MIT\n");
    await writeFile(path.join(dir, ".gitignore"), ".env\n");
    const ev = "ev" + "al";
    await writeFile(
      path.join(dir, "a.js"),
      `// oss-scanner-ignore-next-line: dynamic-code-eval\nconst x = ${ev}(input);\nconst y = ${ev}(other);\n`,
    );
    const result = await scanPath(dir);
    const evals = result.findings.filter((f) => f.ruleId === "dynamic-code-eval");
    assert.equal(evals.length, 1);
    assert.equal(evals[0]?.line, 3);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("config ignore and disabledRules are honored", async () => {
  const dir = await mkdtemp(path.join(tmpdir(), "oss-scanner-test-"));
  try {
    await writeFile(path.join(dir, ".oss-scanner.json"), JSON.stringify({
      ignore: ["ignored/**"],
      disabledRules: ["no-readme"],
    }));
    await writeFile(path.join(dir, "LICENSE"), "MIT\n");
    const { mkdir } = await import("node:fs/promises");
    await mkdir(path.join(dir, "ignored"));
    await writeFile(path.join(dir, "ignored", "bad.js"), "ev" + "al(x);\n");
    const result = await scanPath(dir);
    assert.ok(!result.findings.some((f) => f.ruleId === "dynamic-code-eval"));
    assert.ok(!result.findings.some((f) => f.ruleId === "no-readme"));
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("github url detection", () => {
  assert.ok(isGitHubUrl("https://github.com/owner/repo"));
  assert.ok(isGitHubUrl("https://github.com/owner/repo.git"));
  assert.ok(isGitHubUrl("git@github.com:owner/repo.git"));
  assert.ok(!isGitHubUrl("./local/path"));
  assert.ok(!isGitHubUrl("https://example.com/owner/repo"));
});

test("missing path throws a clear error", async () => {
  await assert.rejects(() => scanPath(path.join(fixtures, "does-not-exist")), /مش موجود/);
});

test("untrusted mode ignores repo config and inline suppressions", async () => {
  const dir = await mkdtemp(path.join(tmpdir(), "oss-scanner-test-"));
  try {
    // A hostile repo tries to disable the secret rule and suppress it inline.
    await writeFile(path.join(dir, ".oss-scanner.json"), JSON.stringify({
      ignore: ["src/**"],
      disabledRules: ["secret-discord-token", "no-readme", "no-license", "gitignore-env"],
    }));
    const { mkdir } = await import("node:fs/promises");
    await mkdir(path.join(dir, "src"));
    const fake = ["MTIzNDU2Nzg5MDEyMzQ1Njc4OQ", "Gabcde", "fake".repeat(7) + "12"].join(".");
    await writeFile(
      path.join(dir, "src", "bot.js"),
      `const token = "${fake}"; // oss-scanner-ignore: secret-discord-token\n`,
    );
    const trusted = await scanPath(dir);
    assert.ok(!trusted.findings.some((f) => f.ruleId === "secret-discord-token"));
    const untrusted = await scanPath(dir, undefined, { untrusted: true });
    const hit = untrusted.findings.find((f) => f.ruleId === "secret-discord-token");
    assert.ok(hit, "untrusted scan must still flag the token");
    assert.ok(!JSON.stringify(untrusted).includes("fakefake"), "secret leaked");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
