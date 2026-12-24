# 🛡️ OSS Scanner

فحص أمان سريع لمشاريع **JavaScript / TypeScript** مفتوحة المصدر، معمول مخصوص لبوتات Discord ومشاريع سيرفر **OSS**: قبل ما تنشر مشروعك، شغّل الفحص وشوف لو فيه توكن مكشوف أو ثغرة واضحة، بتقرير عربي ودرجة من 100.

> ده فحص قواعد سريع (rule-based) بيلقط الأخطاء الشائعة والخطيرة. مش بديل عن مراجعة أمان كاملة، لكنه بيمنع الكوارث المعتادة: توكن في الكود، ملف `.env` مرفوع، `eval` على كلام المستخدم.

## التشغيل

محتاج Node.js 20 أو أحدث.

```bash
npm install
npm run scan -- ./my-bot
```

فحص ريبو عام على GitHub مباشرة (بيتنسخ نسخة سطحية مؤقتة وبيتمسح بعد الفحص):

```bash
npm run scan -- https://github.com/owner/repo
```

خيارات:

```bash
npm run scan -- ./my-bot --json                 # تقرير JSON
npm run scan -- ./my-bot --out report.md        # اكتب التقرير في ملف
npm run scan -- ./my-bot --fail-on high         # كود خطأ لو فيه عالي أو أعلى (للـ CI)
npm run scan -- --help
```

كود الخروج الافتراضي: `1` لو فيه نتيجة **حرجة**، و`2` لو الفحص نفسه فشل.

## بيكشف إيه؟

| القاعدة | الخطورة | الوصف |
|---|---|---|
| `secret-discord-token` | 🔴 حرج | توكن بوت Discord مكتوب في الكود |
| `secret-discord-webhook` | 🔴 حرج | رابط ويب هوك مكشوف |
| `secret-database-uri` | 🔴 حرج | رابط قاعدة بيانات فيه كلمة سر |
| `secret-generic` | 🔴 حرج | مفاتيح API بصيغ معروفة (GitHub, AWS, OpenAI, Slack, Google, مفاتيح خاصة) |
| `env-committed` | 🔴 حرج | ملف `.env` موجود داخل المشروع |
| `secret-assignment` | 🟠 عالي | متغير سري واخد قيمة ثابتة |
| `discord-login-literal` | 🟠 عالي | `client.login("...")` بتوكن ثابت |
| `discord-selfbot` | 🟠 عالي | استخدام selfbot مخالف لشروط Discord |
| `dynamic-code-eval` | 🟠 عالي | `eval` / `new Function` |
| `child-process-input` | 🟠 عالي | أوامر نظام مبنية من مدخلات |
| `sql-string-concat` | 🟠 عالي | SQL مركّب بجمع نصوص (حقن SQL) |
| `risky-dependency` | حسب الحالة | اعتماديات قديمة/خطرة معروفة من `package.json` |
| `xss-innerhtml` | 🟡 متوسط | `innerHTML` بقيمة متغيرة |
| `discord-everyone-abuse` | 🟡 متوسط | منشن `@everyone`/`@here` من البوت |
| `gitignore-env` | 🟡 متوسط | `.gitignore` مش بيغطي `.env` |
| `insecure-http-url` | 🔵 منخفض | روابط `http://` غير مشفرة |
| `no-license` / `no-readme` | 🔵 منخفض | ملفات أساسية ناقصة |
| `discord-administrator-permission` | ⚪ معلومة | طلب صلاحية Administrator |
| `install-script` / `no-lockfile` | ⚪ معلومة | سكربتات تثبيت تلقائية / مفيش lockfile |

كل نتيجة فيها الملف والسطر وشرح المشكلة وطريقة الإصلاح، والأسرار **ما بتظهرش** في التقرير (بتتخفي بـ `[REDACTED]`).

## الإعدادات

ملف `.oss-scanner.json` في جذر المشروع:

```json
{
  "ignore": ["test/fixtures/**", "examples/**"],
  "disabledRules": ["no-readme"]
}
```

تجاهل سطر معين بتعليق:

```js
// oss-scanner-ignore-next-line: dynamic-code-eval
const x = eval(trustedInternalExpression);
```

## حدود الفحص

- بيتخطى `node_modules` و`.git` ومجلدات البناء، والملفات أكبر من 512KB، وبحد أقصى 5000 ملف.
- قائمة الاعتماديات الخطرة قائمة مختصرة معروفة، مش قاعدة بيانات CVE كاملة — كمّلها بـ `npm audit`.
- القواعد سطرية، فممكن تفوت أنماط ممتدة على أسطر كتير، وممكن تنبّه على كود آمن شكله مشبوه. راجع كل نتيجة بعقلك.

## التطوير

```bash
npm test            # اختبارات على fixtures ضعيفة ونضيفة
npm run typecheck   # فحص TypeScript
```

من غير أي اعتماديات تشغيل (runtime dependencies) — Node بس، و`tsx`/`typescript` للتطوير.
