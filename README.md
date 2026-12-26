# 🛡️ OSS Scanner V2

فحص أمان لمشاريع **JavaScript / TypeScript** مفتوحة المصدر، معمول مخصوص لبوتات **Discord**: أسرار مكشوفة، تحليل AST مع تتبع مدخلات المستخدم، فحص اعتماديات، وتقارير عربية بدرجة من 100.

> A security scanner for open-source JS/TS projects and Discord bots: secret detection, AST taint analysis, dependency intelligence (OSV), and Arabic reports (terminal / JSON / Markdown / HTML).

> ده فحص آلي بيلقط الأخطاء الشائعة والخطيرة. مش بديل عن مراجعة أمان كاملة، والنتيجة مش ضمان أمان.

## التثبيت والتشغيل

محتاج Node.js 20 أو أحدث.

```bash
npm install -g oss-scanner        # أو npx oss-scanner
oss-scanner scan ./my-bot
oss-scanner scan https://github.com/owner/repo
```

من الريبو نفسه:

```bash
npm install
npm run build
node dist/cli.js scan ./my-bot
```

## أوامر CLI

```bash
oss-scanner scan <مسار|رابط-GitHub> [خيارات]
oss-scanner rules                  # قائمة كل القواعد
oss-scanner init                   # إنشاء .oss-scanner.json
oss-scanner version
```

| الخيار | الوصف |
|---|---|
| `--format terminal\|json\|markdown\|html` | صيغة التقرير (الافتراضي terminal) |
| `--json` | اختصار JSON |
| `--output <ملف>` | كتابة التقرير في ملف |
| `--severity <مستوى>` | عرض النتائج بالمستوى ده أو أعلى |
| `--fail-on <مستوى\|none>` | كود خروج 1 عند المستوى ده أو أعلى (الافتراضي `critical`) |
| `--offline` | من غير استعلام OSV |
| `--config <ملف>` | ملف إعدادات بديل |
| `--max-files <رقم>` | حد عدد الملفات |

أكواد الخروج: `0` نضيف حسب `--fail-on` · `1` نتائج عند الحد أو أعلى · `2` خطأ في الفحص نفسه.

فحص ريبو GitHub بينسخه نسخة سطحية مؤقتة، يفحصه كمشروع **غير موثوق** (إعدادات الريبو نفسه ما تقدرش تخفي نتائج)، ويمسح النسخة بعدها. الفاحص **ما بينفذش** كود المشروع المفحوص ولا بيثبت اعتمادياته أبدًا.

## بيكشف إيه؟

### أسرار (Secrets)
توكنات Discord وWebhooks، GitHub، AWS، Google، OpenAI، Stripe، Slack، JWT، روابط قواعد بيانات بكلمات سر، مفاتيح خاصة PEM، قيم سرية ثابتة (مع فلترة placeholders وentropy)، وأنماط مخصصة من الإعدادات. الأسرار **ما بتظهرش** في أي تقرير — بتتخفي بـ `[REDACTED]`، وما بتتبعتش لأي خدمة خارجية.

### ملف .env
بيفرّق بين: متعقب في Git فعلًا (`env-committed` حرج)، موجود محليًا ومتجاهل (`env-ignored-local` معلومة)، حالة غير مؤكدة من غير بيانات Git (`env-untracked` عالي)، وقوالب `.env.example` (نضيفة).

### تحليل AST وحقن (Injection)
تحليل JavaScript/TypeScript بمحرك TypeScript مع تتبع بسيط لمدخلات المستخدم (`message.content`، `req.*`، خيارات الـinteraction): `eval`/`new Function`، حقن أوامر، SQL مركّب، XSS (`innerHTML`)، SSRF، Path Traversal، Open Redirect، فك تسلسل غير آمن، واستيراد ديناميكي. كل نتيجة ليها **ثقة**: مؤكدة / عالية / متوسطة / منخفضة — الثوابت والتعليقات والنصوص ما بتتعلّمش.

### Discord
توكن ثابت في `client.login()`، selfbot، منشن `@everyone`، طلب Administrator (اشتراطها لتشغيل أمر إداري **مش** بيتعلّم)، Intents مميزة، إنشاء Webhooks، وأوامر حساسة من غير فحص صلاحية واضح.

### اعتماديات
قراءة `package.json` وlockfiles: npm (`package-lock.json`)، pnpm، Yarn، Bun (`bun.lock`؛ و`bun.lockb` وجوده بس). اعتماديات مباشرة وغير مباشرة بإصدارات مثبتة فعلية. قائمة معروفة للخطرة/المتوقفة أوفلاين، واستعلام اختياري من [OSV.dev](https://osv.dev) للثغرات المعروفة (CLI افتراضيًا، `--offline` للإيقاف؛ النتائج بتتخزن مؤقتًا 24 ساعة، وفشل الشبكة بيتحول لتحذير مش لادعاء). القديم مش معناه ثغرة مؤكدة.

### النتيجة (Score)
خصم حسب الخطورة × الثقة، بسقف لكل قاعدة، و`info` ما بيخصمش. التقرير بيشرح الخصومات قاعدة قاعدة.

## التقارير
Terminal ملوّن، JSON منظم، Markdown لطلبات GitHub، وHTML ذاتي الاكتفاء (من غير أي موارد خارجية). كلها بتحجب الأسرار.

## الإعدادات

`.oss-scanner.json` في جذر المشروع (`oss-scanner init` بيولّده، وفيه مثال في `.oss-scanner.example.json`):

```json
{
  "ignore": ["test/fixtures/**", "examples/**"],
  "disabledRules": ["no-readme"],
  "severityOverrides": { "discord-everyone-abuse": "high" },
  "customSecretPatterns": [{ "id": "acme", "pattern": "ACME-[0-9]{8}", "severity": "critical" }],
  "suppressions": [{ "ruleId": "dynamic-code-eval", "file": "src/legacy.js", "reason": "reviewed" }],
  "limits": { "maxFiles": 5000, "maxFileBytes": 524288 },
  "report": { "format": "markdown" },
  "dependencyAudit": { "online": false },
  "offline": false
}
```

| الخاصية | الوصف |
|---|---|
| `ignore` | أنماط glob لمسارات تتخطى |
| `disabledRules` | قواعد معطلة بالكامل |
| `severityOverrides` | تغيير خطورة قاعدة |
| `customSecretPatterns` | أنماط أسرار خاصة بمشروعك |
| `suppressions` | كتم نتيجة محددة (قاعدة + ملف + سطر اختياري) |
| `limits` | حد الملفات وحجم الملف الواحد |
| `report.format` | الصيغة الافتراضية |
| `dependencyAudit.online` | استعلام OSV من المكتبة |
| `offline` | منع أي شبكة |

تجاهل سطر معين:

```js
// oss-scanner-ignore-next-line: dynamic-code-eval
const x = eval(trustedInternalExpression);
```

## GitHub Actions

فيه workflow جاهز في `.github/workflows/oss-scanner.yml`: بيفحص عند push وpull request، بيولّد تقارير Markdown وJSON ويرفعها كـartifacts، وبيفشل حسب `FAIL_ON` (الافتراضي `high`). عدّل `FAIL_ON` حسب مشروعك. ما بيحتاجش أي أسرار.

## كمكتبة (Library)

```ts
import { scanPath, scanTarget, toMarkdownReport } from "oss-scanner";

const result = await scanPath("./my-bot");            // أوفلاين افتراضيًا
const remote = await scanTarget("https://github.com/owner/repo");
console.log(result.score, result.summary);
```

`scanPath(root, label?, options?)` — خيارات: `untrusted` (تجاهل إعدادات/تجاهلات المشروع المفحوص)، `online` (OSV)، `config`/`configPath`، `maxFiles`، `signal` للإلغاء، `onProgress`.

## حدود الفحص

- تتبع المدخلات بسيط (intra-file)؛ تدفقات معقدة عبر ملفات/دوال ممكن تفوته، ونتائج بثقة منخفضة محتاجة مراجعة بشرية.
- قائمة الاعتماديات الخطرة الأوفلاين مختصرة؛ OSV بيكملها أونلاين، وكمّل دايمًا بـ `npm audit`.
- بيتخطى `node_modules` و`.git` ومجلدات البناء والروابط الرمزية والملفات الثنائية، وبيحترم `.gitignore` في الفحص المحلي الموثوق بس. الفحص الناقص بيتصرح بيه (`incomplete`) مش بيتدفن.
- `bun.lockb` الثنائي ما بيتحلّلش (وجوده بس بيتحسب lockfile).

## التطوير

```bash
npm test            # اختبارات وحدة وتكامل وCLI
npm run typecheck   # فحص TypeScript
npm run build       # بناء dist للإنتاج
```

الاعتمادية الوحيدة وقت التشغيل هي `typescript` (محرك الـAST)؛ `tsx` للتطوير بس.

## المساهمة والترخيص

المساهمات مرحب بيها: قاعدة جديدة = قاعدة + اختبار إيجابي وسلبي + توثيق. الترخيص: MIT — شوف `LICENSE`.
