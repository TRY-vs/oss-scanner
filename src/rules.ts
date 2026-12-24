import type { Severity } from "./types.js";

export interface LineRule {
  id: string;
  severity: Severity;
  title: string;
  message: string;
  fix: string;
  patterns: RegExp[];
  /** Only apply to these extensions (without dot). Undefined = all scanned text files. */
  extensions?: string[];
  /** Extra guard: return false to suppress a pattern match on this line. */
  guard?: (line: string) => boolean;
}

const CODE_EXT = ["js", "ts", "tsx", "jsx", "mjs", "cjs", "mts", "cts"];

const PLACEHOLDER =
  /(your[-_ ]?(token|key|secret|password)|example|placeholder|changeme|replace[-_ ]?me|xxxx+|<[^>]+>|\$\{|process\.env)/i;

export const LINE_RULES: LineRule[] = [
  {
    id: "secret-discord-token",
    severity: "critical",
    title: "توكن Discord مكتوب في الكود",
    message: "لقينا شكل توكن بوت Discord داخل الملف. أي حد يشوف الريبو يقدر يتحكم في البوت بالكامل.",
    fix: "اعمل Reset Token من Discord Developer Portal فورًا، وحط التوكن الجديد في .env واقرأه بـ process.env.DISCORD_TOKEN، وضيف .env لـ .gitignore.",
    patterns: [
      /\b[MN][A-Za-z0-9_-]{23,28}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,}\b/,
      /\bmfa\.[A-Za-z0-9_-]{60,}\b/,
    ],
  },
  {
    id: "secret-discord-webhook",
    severity: "critical",
    title: "رابط Discord Webhook مكشوف",
    message: "رابط الويب هوك فيه سر الإرسال نفسه؛ أي حد معاه الرابط يقدر ينشر رسائل في الروم.",
    fix: "احذف الويب هوك واعمل واحد جديد، وخزن الرابط في .env بدل الكود.",
    patterns: [/discord(?:app)?\.com\/api\/webhooks\/\d{10,}\/[A-Za-z0-9_-]{20,}/],
  },
  {
    id: "secret-database-uri",
    severity: "critical",
    title: "رابط قاعدة بيانات فيه كلمة سر",
    message: "رابط الاتصال بقاعدة البيانات مكتوب بكلمة السر جواه، وده بيدي وصول كامل للبيانات.",
    fix: "غيّر كلمة سر مستخدم قاعدة البيانات، وحط الرابط كامل في .env (مثل MONGODB_URI) من غير ما يترفع على GitHub.",
    patterns: [/mongodb(?:\+srv)?:\/\/[^\s:'"\/]+:[^\s@'"]+@/, /postgres(?:ql)?:\/\/[^\s:'"\/]+:[^\s@'"]+@/, /mysql:\/\/[^\s:'"\/]+:[^\s@'"]+@/],
  },
  {
    id: "secret-generic",
    severity: "critical",
    title: "سر أو مفتاح API مكتوب في الكود",
    message: "لقينا مفتاح API أو سر بصيغة معروفة داخل الملف. الأسرار المرفوعة على GitHub بتتلقط آليًا في دقائق.",
    fix: "ألغِ المفتاح واعمل واحد جديد، وخزنه في .env أو في إعدادات الاستضافة، وما تحطش أسرار في الكود أبدًا.",
    patterns: [
      /\bghp_[A-Za-z0-9]{30,}\b/,
      /\bgithub_pat_[A-Za-z0-9_]{30,}\b/,
      /\bAKIA[0-9A-Z]{16}\b/,
      /\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b/,
      /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/,
      /\bAIza[0-9A-Za-z_-]{35}\b/,
      /-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----/,
    ],
  },
  {
    id: "secret-assignment",
    severity: "high",
    title: "قيمة سرية ثابتة في الكود",
    message: "متغير اسمه بيدل على سر (token/secret/password/apiKey) واخد قيمة نصية ثابتة بدل ما يقرأ من البيئة.",
    fix: "انقل القيمة لـ .env واقرأها بـ process.env، ولو القيمة دي حقيقية واترفعت قبل كده غيّرها.",
    patterns: [
      /\b(?:api[_-]?key|apikey|secret|password|passwd|access[_-]?token|auth[_-]?token|bot[_-]?token|token)\b\s*[:=]\s*['"`][^'"`\s]{12,}['"`]/i,
    ],
    guard: (line) => !PLACEHOLDER.test(line),
  },
  {
    id: "discord-login-literal",
    severity: "high",
    title: "تسجيل دخول البوت بتوكن ثابت",
    message: "client.login() واخدة نص ثابت بدل متغير بيئة، فالتوكن موجود في الكود حتى لو شكله مش واضح.",
    fix: "استخدم client.login(process.env.DISCORD_TOKEN) وحط التوكن في .env.",
    patterns: [/\.login\s*\(\s*['"`][^'"`]{10,}['"`]\s*\)/],
    extensions: CODE_EXT,
    guard: (line) => !PLACEHOLDER.test(line),
  },
  {
    id: "discord-selfbot",
    severity: "high",
    title: "استخدام Selfbot",
    message: "المشروع بيستخدم مكتبة أو أسلوب selfbot (أتمتة حساب مستخدم)، وده مخالف لشروط Discord وممكن يقفل الحساب.",
    fix: "استخدم بوت رسمي من Developer Portal ومكتبة discord.js العادية، وشيل أي اعتماد على حساب مستخدم.",
    patterns: [/discord\.js-selfbot|selfbot-v13|require\(['"]selfbot['"]\)|from ['"]selfbot['"]/i], // oss-scanner-ignore: discord-selfbot
  },
  {
    id: "dynamic-code-eval",
    severity: "high",
    title: "تنفيذ كود ديناميكي (eval / Function)",
    message: "eval أو new Function بينفذوا نص كأنه كود؛ لو النص جاي من مستخدم أو مصدر خارجي فده تنفيذ كود عن بُعد.",
    fix: "شيل eval واكتب منطق صريح أو استخدم JSON.parse للبيانات، وما تنفذش أي نص جاي من بره.",
    patterns: [/\beval\s*\(/, /\bnew\s+Function\s*\(/, /\bvm\.runIn(?:New)?Context\s*\(/],
    extensions: CODE_EXT,
  },
  {
    id: "child-process-input",
    severity: "high",
    title: "أمر نظام بمدخلات متغيرة",
    message: "exec/spawn بيتبني من متغير أو مدخل مستخدم، وده ممكن يتحول لحقن أوامر على السيرفر (Command Injection).",
    fix: "استخدم execFile بوسائط منفصلة من غير shell، وتحقق من المدخلات بقائمة مسموحة، وما تجمعش أوامر بنصوص.",
    patterns: [
      // Bare exec/spawn (not RegExp.prototype.exec) or child_process.* with variable input.
      /(?:(?<![\w.])(?:exec|execSync|spawn|spawnSync|execFile|execFileSync)|(?:child_process|childProcess|cp)\.(?:exec|execSync|spawn|spawnSync|execFile|execFileSync))\s*\([^)]*(?:\$\{|\+|\breq\.|\bmessage\.|\bargs\b|\binput\b|\bcontent\b)/,
      /\bshell\s*:\s*true\b/,
    ],
    extensions: CODE_EXT,
  },
  {
    id: "sql-string-concat",
    severity: "high",
    title: "استعلام SQL مبني بجمع نصوص",
    message: "الاستعلام بيتركب بدمج متغيرات جواه، وده باب كلاسيكي لحقن SQL وسرقة أو حذف البيانات.",
    fix: "استخدم استعلامات مجهزة بمعاملات (parameterized queries / placeholders) أو ORM، وما تدمجش مدخلات في نص SQL.",
    patterns: [
      /\b(?:query|execute|raw|prepare)\s*\(\s*(?:`[^`]*\$\{|['"][^'"]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^'"]*['"]\s*\+)/i,
      /\b(?:SELECT\s+.+\s+FROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b[^'"`]*\$\{/i,
    ],
    extensions: CODE_EXT,
  },
  {
    id: "xss-innerhtml",
    severity: "medium",
    title: "حقن HTML مباشر (innerHTML)",
    message: "تعيين innerHTML بقيمة متغيرة ممكن ينفذ سكربتات لو القيمة فيها محتوى من مستخدم (XSS).",
    fix: "استخدم textContent للنصوص، ولو لازم HTML نظّفه بمكتبة تعقيم موثوقة قبل الإدخال.",
    patterns: [/\.innerHTML\s*=\s*(?:`[^`]*\$\{|[^'"`\s])/, /\bdocument\.write\s*\(/],
    extensions: CODE_EXT,
  },
  {
    id: "discord-everyone-abuse",
    severity: "medium",
    title: "منشن @everyone / @here في رسائل البوت",
    message: "البوت بيبعت منشن جماعي؛ إساءة استخدامه بتزعج الأعضاء وممكن تعرض البوت لقيود من Discord.",
    fix: "شيل المنشن الجماعي أو خليه بأمر صريح وصلاحية إدارية، واضبط allowedMentions على parse فاضية افتراضيًا.",
    patterns: [
      /\b(?:send|reply|edit|setContent)\b[^\n]*@(?:everyone|here)\b/,
      /content\s*:\s*['"`][^'"`]*@(?:everyone|here)\b/,
      /allowedMentions[^\n]*['"]everyone['"]/,
    ],
    extensions: CODE_EXT,
  },
  {
    id: "discord-administrator-permission",
    severity: "info",
    title: "طلب صلاحية Administrator",
    message: "البوت بيطلب صلاحية Administrator الكاملة؛ لو التوكن اتسرب، الضرر بيبقى على السيرفر كله.",
    fix: "اطلب أقل صلاحيات لازمة بس (مبدأ أقل امتياز) بدل Administrator، خصوصًا في رابط الدعوة.",
    patterns: [/PermissionsBitField\.Flags\.Administrator|PermissionFlagsBits\.Administrator|permissions\s*=\s*8\b/],
    extensions: CODE_EXT,
    // Requiring Administrator to *run* a command is good practice, not a request for it.
    guard: (line) => !/userPerms|memberPermissions|defaultMemberPermissions|has\s*\(/.test(line),
  },
  {
    id: "insecure-http-url",
    severity: "low",
    title: "رابط HTTP غير مشفر",
    message: "فيه رابط http:// في الكود؛ البيانات اللي بتعدي عليه ممكن تتقرأ أو تتعدل في الطريق.",
    fix: "استخدم https:// دائمًا، خصوصًا لأي API أو ويب هوك.",
    patterns: [/['"`]http:\/\/(?!localhost|127\.0\.0\.1)[^'"`\s]+['"`]/],
    extensions: CODE_EXT,
    // XML namespace identifiers (e.g. SVG xmlns) are names, not network requests.
    guard: (line) => !/xmlns|w3\.org/.test(line),
  },
];

export interface RiskyDep {
  name: string;
  /** Versions below this are flagged. Omit to flag any version. */
  fixedIn?: string;
  severity: Severity;
  note: string;
}

/** Small curated list of well-known risky/deprecated packages. Not a CVE database. */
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
