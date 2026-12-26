import type { CustomSecretPattern, Severity } from "./types.js";

export interface SecretPattern {
  id: string;
  severity: Severity;
  title: string;
  message: string;
  fix: string;
  pattern: RegExp;
  cwe: string;
}

const FIX = "ألغِ السر واعمل واحد جديد فورًا، وخزنه في .env أو إعدادات الاستضافة، وما تحطش أسرار في الكود أبدًا.";

export const SECRET_PATTERNS: SecretPattern[] = [
  {
    id: "secret-discord-token", severity: "critical", cwe: "CWE-798",
    title: "توكن Discord مكتوب في الكود",
    message: "لقينا شكل توكن بوت Discord داخل الملف. أي حد يشوف الريبو يقدر يتحكم في البوت بالكامل.",
    fix: "اعمل Reset Token من Discord Developer Portal فورًا، وحط التوكن الجديد في .env واقرأه بـ process.env.DISCORD_TOKEN، وضيف .env لـ .gitignore.",
    pattern: /\b[MN][A-Za-z0-9_-]{23,28}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,}\b|\bmfa\.[A-Za-z0-9_-]{60,}\b/,
  },
  {
    id: "secret-discord-webhook", severity: "critical", cwe: "CWE-798",
    title: "رابط Discord Webhook مكشوف",
    message: "رابط الويب هوك فيه سر الإرسال نفسه؛ أي حد معاه الرابط يقدر ينشر رسائل في الروم.",
    fix: "احذف الويب هوك واعمل واحد جديد، وخزن الرابط في .env بدل الكود.",
    pattern: /discord(?:app)?\.com\/api\/webhooks\/\d{10,}\/[A-Za-z0-9_-]{20,}/,
  },
  {
    id: "secret-github-token", severity: "critical", cwe: "CWE-798",
    title: "توكن GitHub مكشوف", message: "لقينا GitHub Personal Access Token في الملف؛ ده بيدي وصول لحسابك وريبو هاتك.",
    fix: FIX, pattern: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{30,}\b/,
  },
  {
    id: "secret-aws-key", severity: "critical", cwe: "CWE-798",
    title: "مفتاح AWS مكشوف", message: "لقينا AWS Access Key ID؛ لو معاه الـ secret key فالحساب كله في خطر (وفواتير تعدين عادة).",
    fix: FIX, pattern: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/,
  },
  {
    id: "secret-google-api-key", severity: "critical", cwe: "CWE-798",
    title: "مفتاح Google API مكشوف", message: "لقينا Google API Key في الملف.",
    fix: FIX, pattern: /\bAIza[0-9A-Za-z_-]{35}\b/,
  },
  {
    id: "secret-openai-key", severity: "critical", cwe: "CWE-798",
    title: "مفتاح OpenAI مكشوف", message: "لقينا مفتاح OpenAI (sk-...)؛ أي حد يقدر يصرف من رصيدك.",
    fix: FIX, pattern: /\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}\b/,
  },
  {
    id: "secret-stripe-key", severity: "critical", cwe: "CWE-798",
    title: "مفتاح Stripe السري مكشوف", message: "لقينا Stripe secret/restricted key (sk_live/rk_live)؛ ده وصول لمدفوعاتك.",
    fix: FIX, pattern: /\b[sr]k_(?:live|test)_[A-Za-z0-9]{16,}\b/,
  },
  {
    id: "secret-slack-token", severity: "critical", cwe: "CWE-798",
    title: "توكن Slack مكشوف", message: "لقينا Slack token في الملف.",
    fix: FIX, pattern: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/,
  },
  {
    id: "secret-private-key", severity: "critical", cwe: "CWE-798",
    title: "مفتاح خاص (Private Key) في المشروع", message: "لقينا بداية مفتاح خاص PEM؛ المفاتيح الخاصة ما تترفعش أبدًا.",
    fix: "اعتبر المفتاح مكشوف واعمل زوج مفاتيح جديد، وخزن الخاص بره الريبو.",
    pattern: /-----BEGIN (?:RSA |EC |OPENSSH |PGP |DSA )?PRIVATE KEY-----/,
  },
  {
    id: "secret-database-uri", severity: "critical", cwe: "CWE-798",
    title: "رابط قاعدة بيانات فيه كلمة سر",
    message: "رابط الاتصال بقاعدة البيانات مكتوب بكلمة السر جواه، وده بيدي وصول كامل للبيانات.",
    fix: "غيّر كلمة سر مستخدم قاعدة البيانات، وحط الرابط كامل في .env (مثل MONGODB_URI).",
    pattern: /(?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|redis|amqp):\/\/[^\s:'"\/]+:[^\s@'"]+@/,
  },
  {
    id: "secret-jwt", severity: "high", cwe: "CWE-798",
    title: "JWT مكتوب في الكود", message: "لقينا JWT كامل في الملف؛ لو ده توكن جلسة أو خدمة فهو قابل للاستخدام مباشرة.",
    fix: FIX, pattern: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/,
  },
];

export const PLACEHOLDER =
  /(your[-_ ]?(token|key|secret|password)|example|placeholder|changeme|replace[-_ ]?me|xxxx+|fake|dummy|sample|test[-_ ]?token|<[^>]+>|\$\{|process\.env|redacted)/i;

/** Shannon entropy (bits/char). */
export function entropy(s: string): number {
  const freq = new Map<string, number>();
  for (const c of s) freq.set(c, (freq.get(c) ?? 0) + 1);
  let h = 0;
  for (const n of freq.values()) {
    const p = n / s.length;
    h -= p * Math.log2(p);
  }
  return h;
}

const ASSIGNMENT =
  /\b(api[_-]?key|apikey|secret|password|passwd|access[_-]?token|auth[_-]?token|bot[_-]?token|token|jwt[_-]?secret|private[_-]?key)\b\s*[:=]\s*['"`]([^'"`\s]{8,})['"`]/gi;

/**
 * Context-aware secret-assignment detection: name suggests a secret, value is
 * not a placeholder, and (for shorter values) entropy is high enough.
 */
export function findSecretAssignments(line: string): { name: string; valueLength: number }[] {
  if (PLACEHOLDER.test(line)) return [];
  const out: { name: string; valueLength: number }[] = [];
  for (const m of line.matchAll(ASSIGNMENT)) {
    const value = m[2]!;
    if (/^(.)\1+$/.test(value)) continue; // aaaaaaaa
    if (value.length < 16 && entropy(value) < 3.2) continue;
    out.push({ name: m[1]!, valueLength: value.length });
  }
  return out;
}

/** High-entropy quoted strings not already covered (info-level signal, used sparingly). */
export function findHighEntropy(line: string): boolean {
  if (PLACEHOLDER.test(line)) return false;
  for (const m of line.matchAll(/['"`]([A-Za-z0-9+/=_-]{32,})['"`]/g)) {
    const v = m[1]!;
    if (/^[0-9a-f]+$/i.test(v)) continue; // hashes / hex ids are common and usually not secrets
    if (entropy(v) >= 4.5) return true;
  }
  return false;
}

export function compileCustomPatterns(custom: CustomSecretPattern[]): SecretPattern[] {
  return custom.map((c) => ({
    id: c.id.startsWith("secret-") ? c.id : `secret-custom-${c.id}`,
    severity: c.severity ?? "critical",
    title: c.title ?? `سر مخصص (${c.id})`,
    message: "لقينا قيمة مطابقة لنمط سر مخصص معرف في إعدادات المشروع.",
    fix: FIX,
    pattern: new RegExp(c.pattern),
    cwe: "CWE-798",
  }));
}

/** Never echo a secret back in any output. */
export function redact(line: string, extra: SecretPattern[] = []): string {
  let out = line;
  for (const p of [...SECRET_PATTERNS, ...extra]) {
    out = out.replace(new RegExp(p.pattern.source, "g"), "[REDACTED]");
  }
  out = out
    .replace(/discord(?:app)?\.com\/api\/webhooks\/\d+\/[A-Za-z0-9_-]+/g, "discord.com/api/webhooks/[REDACTED]")
    .replace(/((?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|redis|amqp):\/\/[^\s:'"\/]+:)[^\s@'"]+@/g, "$1[REDACTED]@")
    .replace(
      /(\b(?:api[_-]?key|apikey|secret|password|passwd|access[_-]?token|auth[_-]?token|bot[_-]?token|token|jwt[_-]?secret)\b\s*[:=]\s*)['"`][^'"`]*['"`]/gi,
      "$1'[REDACTED]'",
    )
    .replace(/(['"`])[A-Za-z0-9+/=_-]{32,}(['"`])/g, "$1[REDACTED]$2");
  return out.trim().slice(0, 160);
}
