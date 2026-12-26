import assert from "node:assert/strict";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { analyzeAst } from "../src/ast.js";
import { parseDependencies } from "../src/deps.js";
import { scanPath } from "../src/scanner.js";
import { walk } from "../src/walker.js";

async function tmpProject(files: Record<string, string>): Promise<string> {
  const dir = await mkdtemp(path.join(tmpdir(), "oss-scanner-pr-"));
  for (const [rel, content] of Object.entries(files)) {
    await mkdir(path.join(dir, path.dirname(rel)), { recursive: true });
    await writeFile(path.join(dir, rel), content);
  }
  return dir;
}
const ev = "ev" + "al";

// --- 2. Dependency directness ---
test("deps: scoped direct, nested transitive, multi-version, alias, workspace", async () => {
  const lock = {
    name: "x", version: "1.0.0", lockfileVersion: 3,
    packages: {
      "": {
        name: "x", version: "1.0.0",
        dependencies: {
          "@scope/direct": "^1.0.0",
          lodash: "^4.17.20",
          alias: "npm:real-pkg@^2.0.0",
          "my-lib": "workspace:*",
        },
      },
      "node_modules/@scope/direct": { version: "1.4.0" },
      "node_modules/lodash": { version: "4.17.21" },
      "node_modules/alias": { name: "real-pkg", version: "2.3.0" },
      "node_modules/my-lib": { resolved: "packages/my-lib", link: true },
      "packages/my-lib": { name: "my-lib", version: "0.1.0" },
      "node_modules/foo": { version: "1.0.0" },
      "node_modules/foo/node_modules/lodash": { version: "3.10.1" },
      "node_modules/foo/node_modules/@scope/direct": { version: "0.9.0" },
    },
  };
  const dir = await tmpProject({
    "package.json": JSON.stringify({
      name: "x", version: "1.0.0",
      dependencies: {
        "@scope/direct": "^1.0.0", lodash: "^4.17.20",
        alias: "npm:real-pkg@^2.0.0", "my-lib": "workspace:*",
      },
    }),
    "package-lock.json": JSON.stringify(lock),
  });
  try {
    const parsed = await parseDependencies(dir, new Set(["package.json", "package-lock.json"]));
    const find = (name: string, version: string) =>
      parsed.deps.find((d) => d.name === name && d.version === version);
    assert.equal(find("@scope/direct", "1.4.0")?.direct, true, "scoped direct");
    assert.equal(find("@scope/direct", "0.9.0")?.direct, false, "nested scoped transitive");
    assert.equal(find("lodash", "4.17.21")?.direct, true, "resolved direct wins over range base");
    assert.equal(find("lodash", "3.10.1")?.direct, false, "nested lodash transitive");
    assert.ok(!find("lodash", "4.17.20"), "range-base duplicate must be merged away");
    const alias = parsed.deps.find((d) => d.name === "real-pkg" || d.name === "alias");
    assert.equal(alias?.direct, true, "alias direct");
    assert.equal(alias?.version, "2.3.0");
    const ws = parsed.deps.find((d) => d.name === "my-lib");
    assert.equal(ws?.direct, true, "workspace direct");
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test("deps: v1 lockfile nested deps are transitive", async () => {
  const dir = await tmpProject({
    "package.json": JSON.stringify({ name: "x", dependencies: { lodash: "^4.0.0" } }),
    "package-lock.json": JSON.stringify({
      lockfileVersion: 1,
      dependencies: {
        lodash: { version: "4.17.21" },
        foo: { version: "1.0.0", dependencies: { lodash: { version: "3.10.1" } } },
      },
    }),
  });
  try {
    const parsed = await parseDependencies(dir, new Set(["package.json", "package-lock.json"]));
    assert.equal(parsed.deps.find((d) => d.name === "lodash" && d.version === "4.17.21")?.direct, true);
    assert.equal(parsed.deps.find((d) => d.name === "lodash" && d.version === "3.10.1")?.direct, false);
    assert.equal(parsed.deps.find((d) => d.name === "foo")?.direct, false);
  } finally { await rm(dir, { recursive: true, force: true }); }
});

// --- 3. AST scope-aware taint ---
test("ast: taint does not leak between functions / shadowed / reassigned / string literal", () => {
  const code = `
    function a(message) { const x = message.content; return ${ev}(x); }
    function b() { const x = "hello"; return ${ev}(x); }
    function c(message) { let y = message.content; y = "safe"; return ${ev}(y); }
    function d() { const z = "message.content"; return ${ev}(z); }
    function e(message) { const x = message.content; { const x = "inner"; ${ev}(x); } return ${ev}(x); }
  `;
  const findings = analyzeAst("a.js", code, new Set())
    .filter((f) => f.ruleId === "dynamic-code-eval");
  const confirmed = findings.filter((f) => f.confidence === "confirmed");
  // a() and outer e() are confirmed; b/c/d/inner-e must not be.
  assert.equal(confirmed.length, 2, JSON.stringify(findings.map((f) => [f.line, f.confidence])));
});

// --- 4. Discord webhook management ---
test("discord webhook: protected not flagged, unprotected handler flagged, unknown low", () => {
  const protectedCode = `
    const { Client } = require("discord.js");
    client.on("interactionCreate", async (interaction) => {
      if (!interaction.memberPermissions.has("ManageWebhooks")) return;
      await interaction.channel.createWebhook({ name: "x" });
    });`;
  const unprotected = `
    const { Client } = require("discord.js");
    client.on("messageCreate", async (message) => {
      await message.channel.createWebhook({ name: "x" });
    });`;
  const unknown = `
    const { Client } = require("discord.js");
    async function setup(channel) { await channel.createWebhook({ name: "x" }); }`;
  const pick = (code: string) =>
    analyzeAst("bot.js", code, new Set()).filter((f) => f.ruleId === "discord-webhook-management");
  assert.equal(pick(protectedCode).length, 0, "protected webhook must not be flagged");
  const un = pick(unprotected);
  assert.equal(un.length, 1);
  assert.equal(un[0]?.severity, "medium");
  const unk = pick(unknown);
  assert.equal(unk.length, 1);
  assert.equal(unk[0]?.confidence, "low");
});

// --- 5. Walker prioritization ---
test("walker: important files late in traversal survive the cap", async () => {
  const files: Record<string, string> = {};
  for (let i = 0; i < 200; i++) files[`aaa/junk${String(i).padStart(3, "0")}.bin`] = "x";
  files["zzz/package.json"] = "{}";
  files["zzz/src/bot.js"] = "console.log(1)";
  files["zzz/.env"] = "A=1";
  const dir = await tmpProject(files);
  try {
    const res = await walk(dir, { ignoreRes: [], maxFiles: 10, respectGitignore: false });
    assert.ok(res.files.includes("zzz/package.json"), res.files.join(","));
    assert.ok(res.files.includes("zzz/src/bot.js"), res.files.join(","));
    assert.ok(res.files.includes("zzz/.env"), res.files.join(","));
    assert.equal(res.files.length, 10);
    assert.equal(res.truncated, true);
  } finally { await rm(dir, { recursive: true, force: true }); }
});

// --- 6. scanTarget untrusted boundary is covered by code inspection + scanPath untrusted test;
// here: caller config still applies in untrusted mode, repo config does not.
test("untrusted: explicit caller config applies, repo config ignored", async () => {
  const dir = await tmpProject({
    "README.md": "# x\n", "LICENSE": "MIT\n", ".gitignore": ".env\n",
    ".oss-scanner.json": JSON.stringify({ disabledRules: ["dynamic-code-eval"] }),
    "a.js": `${ev}(input);\n`,
  });
  try {
    const untrusted = await scanPath(dir, undefined, { untrusted: true, online: false });
    assert.ok(untrusted.findings.some((f) => f.ruleId === "dynamic-code-eval"));
    const callerCfg = await scanPath(dir, undefined, {
      untrusted: true, online: false,
      config: { disabledRules: ["dynamic-code-eval"] },
    });
    assert.ok(!callerCfg.findings.some((f) => f.ruleId === "dynamic-code-eval"));
  } finally { await rm(dir, { recursive: true, force: true }); }
});

// --- 4b. Webhook authorization: reading permissions is not a guard ---
test("discord webhook: read-only permission access does not protect (false negatives)", () => {
  const pick = (code: string) =>
    analyzeAst("bot.js", code, new Set()).filter((f) => f.ruleId === "discord-webhook-management");
  const head = `const { Client } = require("discord.js");\n`;
  const cases: Record<string, string> = {
    "memberPermissions read and logged": `${head}
      client.on("interactionCreate", async (interaction) => {
        console.log(interaction.memberPermissions);
        await interaction.channel.createWebhook({ name: "x" });
      });`,
    "ownerId read into a variable": `${head}
      client.on("messageCreate", async (message) => {
        const owner = message.guild.ownerId;
        console.log(owner);
        await message.channel.createWebhook({ name: "x" });
      });`,
    "check result ignored": `${head}
      client.on("interactionCreate", async (interaction) => {
        interaction.memberPermissions.has("ManageWebhooks");
        await interaction.channel.createWebhook({ name: "x" });
      });`,
    "isAdmin result ignored": `${head}
      client.on("messageCreate", async (message) => {
        isAdmin(message.member);
        await message.channel.createWebhook({ name: "x" });
      });`,
    "check after the webhook call": `${head}
      client.on("interactionCreate", async (interaction) => {
        await interaction.channel.createWebhook({ name: "x" });
        if (!interaction.memberPermissions.has("ManageWebhooks")) return;
      });`,
    "webhook in the unauthorized branch": `${head}
      client.on("interactionCreate", async (interaction) => {
        if (interaction.memberPermissions.has("ManageWebhooks")) {
          await interaction.reply("ok");
        } else {
          await interaction.channel.createWebhook({ name: "x" });
        }
      });`,
    "defaultMemberPermissions read": `${head}
      client.on("interactionCreate", async (interaction) => {
        console.log(interaction.command.defaultMemberPermissions);
        await interaction.channel.createWebhook({ name: "x" });
      });`,
    "defaultMemberPermissions null in command": `${head}
      module.exports = {
        data: { name: "hook", defaultMemberPermissions: null },
        async execute(interaction) {
          await interaction.channel.createWebhook({ name: "x" });
        },
      };`,
  };
  for (const [name, code] of Object.entries(cases)) {
    const found = pick(code);
    assert.equal(found.length, 1, `${name}: expected 1 finding, got ${found.length}`);
    assert.equal(found[0]?.severity, "medium", name);
  }
});

test("discord webhook: real authorization guards are not flagged (false positives)", () => {
  const pick = (code: string) =>
    analyzeAst("bot.js", code, new Set()).filter((f) => f.ruleId === "discord-webhook-management");
  const head = `const { Client } = require("discord.js");\n`;
  const cases: Record<string, string> = {
    "positive branch": `${head}
      client.on("interactionCreate", async (interaction) => {
        if (interaction.memberPermissions.has("ManageWebhooks")) {
          await interaction.channel.createWebhook({ name: "x" });
        }
      });`,
    "early throw guard": `${head}
      client.on("messageCreate", async (message) => {
        if (!message.member.permissions.has("ManageWebhooks")) throw new Error("no");
        await message.channel.createWebhook({ name: "x" });
      });`,
    "check stored in a variable": `${head}
      client.on("interactionCreate", async (interaction) => {
        const ok = interaction.memberPermissions.has("ManageWebhooks");
        if (!ok) return;
        await interaction.channel.createWebhook({ name: "x" });
      });`,
    "requireAdmin guard statement": `${head}
      client.on("messageCreate", async (message) => {
        requireAdmin(message.member);
        await message.channel.createWebhook({ name: "x" });
      });`,
    "owner equality branch": `${head}
      client.on("messageCreate", async (message) => {
        if (message.author.id === message.guild.ownerId) {
          await message.channel.createWebhook({ name: "x" });
        }
      });`,
    "owner early return": `${head}
      client.on("messageCreate", async (message) => {
        if (message.author.id !== OWNER_ID) return;
        await message.channel.createWebhook({ name: "x" });
      });`,
    "short-circuit": `${head}
      client.on("interactionCreate", async (interaction) => {
        interaction.memberPermissions.has("ManageWebhooks") &&
          await interaction.channel.createWebhook({ name: "x" });
      });`,
    "defaultMemberPermissions declaration": `${head}
      module.exports = {
        data: { name: "hook", defaultMemberPermissions: "536870912" },
        async execute(interaction) {
          await interaction.channel.createWebhook({ name: "x" });
        },
      };`,
    "builder setDefaultMemberPermissions": `${head}
      const { SlashCommandBuilder, PermissionFlagsBits } = require("discord.js");
      module.exports = {
        data: new SlashCommandBuilder().setName("hook")
          .setDefaultMemberPermissions(PermissionFlagsBits.ManageWebhooks),
        async execute(interaction) {
          await interaction.channel.createWebhook({ name: "x" });
        },
      };`,
  };
  for (const [name, code] of Object.entries(cases)) {
    assert.equal(pick(code).length, 0, `${name}: expected no finding`);
  }
});
