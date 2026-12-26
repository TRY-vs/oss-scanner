import type { Confidence, Severity } from "./types.js";
import { SECRET_PATTERNS } from "./secrets.js";

export interface LineRule {
  id: string;
  severity: Severity;
  confidence: Confidence;
  category: string;
  title: string;
  message: string;
  impact?: string;
  fix: string;
  patterns: RegExp[];
  extensions?: string[];
  guard?: (line: string) => boolean;
  cwe?: string;
  /** Rule also covered by AST analysis for code files; line version is fallback for other files. */
  astCovered?: boolean;
}

const CODE = ["js", "ts", "tsx", "jsx", "mjs", "cjs", "mts", "cts"];
const PLACEHOLDER = /(your[-_ ]?(token|key|secret|password)|example|placeholder|changeme|xxxx+|fake|dummy|<[^>]+>|\$\{|process\.env)/i;

export const LINE_RULES: LineRule[] = [
  {
    id: "discord-login-literal", severity: "high", confidence: "high", category: "discord", astCovered: true, cwe: "CWE-798",
    title: "تسجيل دخول البوت بتوكن ثابت",
    message: "client.login() واخدة نص ثابت بدل متغير بيئة، فالتوكن موجود في الكود حتى لو شكله مش واضح.",
    fix: "استخدم client.login(process.env.DISCORD_TOKEN) وحط التوكن في .env.",
    patterns: [/\.login\s*\(\s*['"`][^'"`]{10,}['"`]\s*\)/], extensions: CODE,
    guard: (l) => !PLACEHOLDER.test(l),
  },
  {
    id: "discord-selfbot", severity: "high", confidence: "high", category: "discord", cwe: "CWE-862",
    title: "استخدام Selfbot",
    message: "المشروع بيستخدم مكتبة selfbot (أتمتة حساب مستخدم)، وده مخالف لشروط Discord وممكن يقفل الحساب.",
    impact: "حظر الحساب وفقدان الوصول لكل السيرفرات المرتبطة بيه.",
    fix: "استخدم بوت رسمي من Developer Portal ومكتبة discord.js العادية.",
    patterns: [/discord\.js-selfbot|selfbot-v13|require\(['"]selfbot['"]\)|from ['"]selfbot['"]/i], // oss-scanner-ignore: discord-selfbot
  },
  {
    id: "dynamic-code-eval", severity: "high", confidence: "medium", category: "injection", astCovered: true, cwe: "CWE-95",
    title: "تنفيذ كود ديناميكي (eval / Function)",
    message: "eval أو new Function بينفذوا نص كأنه كود؛ لو النص جاي من مستخدم فده تنفيذ كود عن بُعد.",
    fix: "شيل eval واكتب منطق صريح أو JSON.parse للبيانات.",
    patterns: [/\beval\s*\(/, /\bnew\s+Function\s*\(/, /\bvm\.runIn(?:New)?Context\s*\(/], extensions: CODE,
  },
  {
    id: "child-process-input", severity: "high", confidence: "medium", category: "injection", astCovered: true, cwe: "CWE-78",
    title: "أمر نظام بمدخلات متغيرة",
    message: "exec/spawn بيتبني من متغير أو مدخل مستخدم، وده ممكن يتحول لحقن أوامر (Command Injection).",
    fix: "استخدم execFile بوسائط منفصلة من غير shell، وتحقق من المدخلات بقائمة مسموحة.",
    patterns: [
      /(?:(?<![\w.])(?:exec|execSync|spawn|spawnSync|execFile|execFileSync)|(?:child_process|childProcess|cp)\.(?:exec|execSync|spawn|spawnSync|execFile|execFileSync))\s*\([^)]*(?:\$\{|\+|\breq\.|\bmessage\.|\bargs\b|\binput\b|\bcontent\b)/,
      /\bshell\s*:\s*true\b/,
    ],
    extensions: CODE,
  },
  {
    id: "sql-string-concat", severity: "high", confidence: "medium", category: "injection", astCovered: true, cwe: "CWE-89",
    title: "استعلام SQL مبني بجمع نصوص",
    message: "الاستعلام بيتركب بدمج متغيرات جواه، وده باب كلاسيكي لحقن SQL.",
    fix: "استخدم parameterized queries أو ORM، وما تدمجش مدخلات في نص SQL.",
    patterns: [
      /\b(?:query|execute|raw|prepare)\s*\(\s*(?:`[^`]*\$\{|['"][^'"]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^'"]*['"]\s*\+)/i,
      /\b(?:SELECT\s+.+\s+FROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b[^'"`]*\$\{/i,
    ],
    extensions: CODE,
  },
  {
    id: "xss-innerhtml", severity: "medium", confidence: "medium", category: "injection", astCovered: true, cwe: "CWE-79",
    title: "حقن HTML مباشر (innerHTML)",
    message: "تعيين innerHTML بقيمة متغيرة ممكن ينفذ سكربتات لو القيمة فيها محتوى من مستخدم (XSS).",
    fix: "استخدم textContent للنصوص، ولو لازم HTML نظّفه بمكتبة تعقيم موثوقة.",
    patterns: [/\.innerHTML\s*=\s*(?:`[^`]*\$\{|[^'"`\s])/, /\bdocument\.write\s*\(/], extensions: CODE,
  },
  {
    id: "discord-everyone-abuse", severity: "medium", confidence: "medium", category: "discord", astCovered: true,
    title: "منشن @everyone / @here في رسائل البوت",
    message: "البوت بيبعت منشن جماعي؛ إساءة استخدامه بتزعج الأعضاء وممكن تعرض البوت لقيود.",
    fix: "شيل المنشن الجماعي أو خليه بأمر صريح وصلاحية إدارية، واضبط allowedMentions.",
    patterns: [
      /\b(?:send|reply|edit|setContent)\b[^\n]*@(?:everyone|here)\b/,
      /content\s*:\s*['"`][^'"`]*@(?:everyone|here)\b/,
      /allowedMentions[^\n]*['"]everyone['"]/,
    ],
    extensions: CODE,
  },
  {
    id: "discord-administrator-permission", severity: "info", confidence: "high", category: "discord", astCovered: true, cwe: "CWE-250",
    title: "طلب صلاحية Administrator",
    message: "البوت بيطلب صلاحية Administrator الكاملة؛ لو التوكن اتسرب، الضرر بيبقى على السيرفر كله.",
    fix: "اطلب أقل صلاحيات لازمة بس بدل Administrator، خصوصًا في رابط الدعوة.",
    patterns: [/PermissionsBitField\.Flags\.Administrator|PermissionFlagsBits\.Administrator|permissions\s*=\s*8\b/],
    extensions: CODE,
    guard: (l) => !/userPerms|memberPermissions|defaultMemberPermissions|has\s*\(/.test(l),
  },
  {
    id: "insecure-http-url", severity: "low", confidence: "high", category: "transport", cwe: "CWE-319",
    title: "رابط HTTP غير مشفر",
    message: "فيه رابط http:// في الكود؛ البيانات اللي بتعدي عليه ممكن تتقرأ أو تتعدل في الطريق.",
    fix: "استخدم https:// دائمًا، خصوصًا لأي API أو ويب هوك.",
    patterns: [/['"`]http:\/\/(?!localhost|127\.0\.0\.1)[^'"`\s]+['"`]/], extensions: CODE,
    guard: (l) => !/xmlns|w3\.org/.test(l),
  },
];

export interface RiskyDep { name: string; fixedIn?: string; severity: Severity; note: string }

/** Curated known-risky/deprecated packages. Evidence-based offline list, not a CVE database. */
export const RISKY_DEPS: RiskyDep[] = [
  { name: "discord.js-selfbot-v13", severity: "critical", note: "مكتبة selfbot مخالفة لشروط Discord وتعرض الحساب للحظر." }, // oss-scanner-ignore: discord-selfbot
  { name: "discord.js", fixedIn: "14.0.0", severity: "medium", note: "إصدارات discord.js قبل 14 قديمة ولا تستقبل إصلاحات أمان." },
  { name: "lodash", fixedIn: "4.17.21", severity: "high", note: "إصدارات lodash القديمة فيها ثغرات prototype pollution معروفة." },
  { name: "minimist", fixedIn: "1.2.6", severity: "high", note: "minimist قبل 1.2.6 فيه ثغرة prototype pollution." },
  { name: "jsonwebtoken", fixedIn: "9.0.0", severity: "high", note: "jsonwebtoken قبل 9 فيه ثغرات تحقق من التوقيع." },
  { name: "axios", fixedIn: "1.6.0", severity: "medium", note: "axios قبل 1.6 فيه مشاكل SSRF وتسريب بيانات اعتماد عبر إعادة التوجيه." },
  { name: "express", fixedIn: "4.19.2", severity: "medium", note: "express قبل 4.19.2 فيه ثغرة open redirect معروفة." },
  { name: "ws", fixedIn: "8.17.1", severity: "high", note: "ws قبل 8.17.1 فيه ثغرة حجب خدمة (DoS)." },
  { name: "tar", fixedIn: "6.2.1", severity: "high", note: "tar قبل 6.2.1 فيه ثغرات استخراج ملفات خارج المجلد." },
  { name: "semver", fixedIn: "7.5.2", severity: "medium", note: "semver قبل 7.5.2 فيه ثغرة ReDoS." },
  { name: "tough-cookie", fixedIn: "4.1.3", severity: "medium", note: "tough-cookie قبل 4.1.3 فيه ثغرة prototype pollution." },
  { name: "xml2js", fixedIn: "0.5.0", severity: "medium", note: "xml2js قبل 0.5 فيه ثغرة prototype pollution." },
  { name: "node-fetch", fixedIn: "2.6.7", severity: "medium", note: "node-fetch v2 قبل 2.6.7 فيه مشكلة تسريب هيدرز عند إعادة التوجيه." },
  { name: "request", severity: "medium", note: "مكتبة request متوقفة من سنين ولا تستقبل إصلاحات؛ استخدم fetch أو undici." },
  { name: "moment", severity: "low", note: "moment في وضع صيانة فقط؛ فكر في بديل أخف مثل dayjs أو Intl." },
];

export interface RuleInfo { id: string; severity: Severity; category: string; title: string }

export const RULE_CATALOG: RuleInfo[] = [
  ...SECRET_PATTERNS.map((p) => ({ id: p.id, severity: p.severity, category: "secrets", title: p.title })),
  { id: "secret-assignment", severity: "high", category: "secrets", title: "قيمة سرية ثابتة في الكود" },
  { id: "secret-high-entropy", severity: "info", category: "secrets", title: "نص عالي العشوائية (احتمال سر)" },
  ...LINE_RULES.map((r) => ({ id: r.id, severity: r.severity, category: r.category, title: r.title })),
  { id: "ssrf-user-url", severity: "high", category: "injection", title: "طلب شبكة لرابط من مدخل مستخدم (SSRF)" },
  { id: "path-traversal", severity: "high", category: "injection", title: "وصول لملفات بمسار من مدخل مستخدم" },
  { id: "open-redirect", severity: "medium", category: "injection", title: "إعادة توجيه لرابط من مدخل مستخدم" },
  { id: "unsafe-deserialization", severity: "high", category: "injection", title: "فك تسلسل غير آمن" },
  { id: "dynamic-import-input", severity: "medium", category: "injection", title: "استيراد ديناميكي بمدخل متغير" },
  { id: "discord-privileged-intents", severity: "info", category: "discord", title: "Intents مميزة (Privileged)" },
  { id: "discord-webhook-management", severity: "medium", category: "discord", title: "إنشاء/إدارة Webhooks من البوت" },
  { id: "discord-missing-authorization", severity: "medium", category: "discord", title: "أمر حساس من غير فحص صلاحية واضح" },
  { id: "env-committed", severity: "critical", category: "secrets", title: "ملف .env متعقب في Git" },
  { id: "env-untracked", severity: "high", category: "secrets", title: "ملف .env موجود (حالة Git غير مؤكدة)" },
  { id: "env-ignored-local", severity: "info", category: "secrets", title: "ملف .env محلي متجاهل في Git" },
  { id: "gitignore-env", severity: "medium", category: "project", title: ".gitignore مش بيغطي .env" },
  { id: "risky-dependency", severity: "high", category: "dependencies", title: "اعتمادية خطرة أو قديمة معروفة" },
  { id: "vulnerable-dependency", severity: "high", category: "dependencies", title: "اعتمادية فيها ثغرة معروفة (OSV)" },
  { id: "install-script", severity: "info", category: "dependencies", title: "سكربت تثبيت تلقائي" },
  { id: "no-lockfile", severity: "info", category: "dependencies", title: "مفيش lockfile" },
  { id: "package-json-invalid", severity: "low", category: "project", title: "package.json غير صالح" },
  { id: "no-license", severity: "low", category: "project", title: "مفيش LICENSE" },
  { id: "no-readme", severity: "low", category: "project", title: "مفيش README" },
];
