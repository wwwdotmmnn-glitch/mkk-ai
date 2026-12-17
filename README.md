# mkk Ai — نسخة الخادم للزوار

موقع حقيقي يفتحه أي زائر من المتصفح: دردشة عربية، ومكالمة صوتية بصوت مالك
المستنسخ (ElevenLabs)، ومحادثات الزوار تُحفظ في مشروع Supabase الخاص بمالك
ليشاهدها في لوحة التحكم.

**مهم جداً:** لا يوجد أي مفتاح حقيقي في هذا المستودع أبداً. كل المفاتيح تأتي
من متغيرات البيئة فقط (انظر `.env.example`). لا تضع مفتاحاً حقيقياً في الكود
ولا في GitHub ولا في ملف `.env` يُرفع.

## ما في هذه الحزمة

| الملف | الوظيفة |
|---|---|
| `server.js` | خادم Node (Express) يخدم الصفحة ويوفر الواجهات البرمجية |
| `public/index.html` | واجهة الدردشة العربية (RTL) + زر «مكالمة صوتية» |
| `supabase.sql` | جداول محادثات الزوار + سياسات RLS |
| `vercel.json` | إعداد النشر على Vercel |
| `package.json` | الاعتماديات (Express فقط) |
| `.env.example` | قائمة متغيرات البيئة بقيم وهمية |
| `.gitignore` | يمنع رفع `.env` و `node_modules` |

## الواجهات البرمجية (الخادم فقط)

- `GET /api/health` — حالة الإعدادات: هل Supabase وElevenLabs مفعّلان؟
- `POST /api/chat` — `{ message, history?, conversationId?, visitorName? }` — يعيد `{ reply, preset, conversationId, saved }`. يجيب فوراً عن «من أنت؟» بإجابة مالك الجاهزة، ويحفظ التبادل في Supabase (محاولة لا تُفشل الدردشة إن لم يتوفر الحفظ).
- `POST /api/voice` — `{ text }` — يعيد ملفاً صوتياً `audio/mpeg` بصوت مالك المستنسخ عبر ElevenLabs من الخادم فقط. حد أقصى 10 طلبات في الدقيقة لكل زائر. إن لم تكن مفاتيح ElevenLabs مضبوطة يعيد خطأ 503 واضحاً، ويستخدم المتصفح صوت الجهاز بديلاً.
- `POST /api/visits` — `{ conversationId?, visitorName?, messages: [{role, content}] }` — حفظ صريح لمحادثة زائر في Supabase.
- `POST /api/chat` مع `file: { name, mimeType, data }` — تحليل ملف الزائر (PDF، Word، Excel، PowerPoint، OpenDocument، نص/CSV/JSON، صورة، صوت، فيديو قصير؛ حتى ~3MB) عبر Gemini في الطلب نفسه، بالعربية أو الهولندية. الملف لا يُحفظ في قاعدة البيانات أبداً؛ يظهر في سجل المحادثة اسمه وسؤال الزائر فقط. مفتاح الإيقاف `fileAnalysisEnabled` في لوحة مالك.
- `POST /api/chat` مع رابط صفحة عامة في الرسالة أو طلب بحث صريح («ابحث عن…» / «zoek naar…») — أداة تصفح وقراءة صفحات: الخادم يجلب الصفحة ويستخرج نصها ويجيب منها بالعربية أو الهولندية مع ذكر المصدر. حماية SSRF (منع الروابط الداخلية/الخاصة بعد حل DNS وتثبيت الاتصال على العنوان المفحوص، إعادة توجيه يدوية معاد فحصها)، مهلة 12 ثانية وحجم 512KB ونص 8000 حرف كحد أقصى، ولا تُنفَّذ أوامر داخل الصفحات. مفتاح الإيقاف `pageBrowseEnabled` في لوحة مالك.
- `POST /api/generate-image` — `{ prompt, lang? }` — توليد صورة مجاني: Cloudflare Workers AI إن وُجد `CLOUDFLARE_ACCOUNT_ID` و`CLOUDFLARE_API_TOKEN`، وإلا Pollinations Classic بلا حساب ولا مفتاح (صورة كل ~45 ثانية لكل عنوان خادم، وعليها شعار صغير، والوصف يذهب إلى خدمتهم). مفتاح الإيقاف `imageGenEnabled` في لوحة مالك.

المتصفح لا يتصل بـ ElevenLabs ولا بـ Supabase مباشرة أبداً — فقط بمسارات `/api/*` في هذا الخادم.

## الخطوة 1 — إنشاء جداول Supabase

1. افتح مشروع Supabase: https://izwtutdmwcpilugjtmkz.supabase.co
2. من القائمة اليسرى افتح **SQL Editor** ثم **New query**.
3. الصق كامل محتوى ملف `supabase.sql` ثم اضغط **Run**.
4. تأكد من إنشاء جدولين: `visitor_conversations` و `visitor_messages`.
5. سياسات RLS: الكتابة مسموحة لدور `service_role` فقط (الخادم)، ولا توجد
   كتابة عامة من المتصفح. لذلك الحفظ يحتاج مفتاح `service_role` في الخادم
   (الخطوة 3).

## الخطوة 2 — رفع الكود إلى GitHub

```bash
git init
git add .
git commit -m "mkk Ai server version for visitors"
git branch -M main
git remote add origin https://github.com/<اسم-حسابك>/mkk-ai.git
git push -u origin main
```

تأكد قبل الرفع أن `git status` لا يظهر ملف `.env` — ملف `.gitignore`
يستثنيه. إن ظهر ملف `.env` فلا ترفعه أبداً.

## الخطوة 3 — النشر على Vercel

1. افتح https://vercel.com وسجّل الدخول بحساب GitHub.
2. اضغط **Add New → Project** واختر مستودع `mkk-ai`.
3. اضغط **Deploy** مرة أولى (سيعمل الموقع، لكن الدردشة الصوتية والحفظ لن
   يعملا حتى الخطوة التالية).
4. بعد النشر، افتح المشروع في Vercel ثم **Settings → Environment Variables**
   وأضف هذه المتغيرات (القيم الحقيقية من مصادرها، ولا تكتبها في الكود):

| المتغير | من أين تجلبه |
|---|---|
| `SUPABASE_URL` | Supabase → Project Settings → General → Project URL: `https://izwtutdmwcpilugjtmkz.supabase.co` |
| `SUPABASE_ANON_KEY` | Supabase → Settings → API Keys → anon / publishable |
| `SUPABASE_SERVICE_ROLE_KEY` | Supabase → Settings → API Keys → service_role (مطلوب لحفظ محادثات الزوار — لا تشاركه مع أحد) |
| `ELEVENLABS_API_KEY` | elevenlabs.io → Settings → API Keys |
| `ELEVENLABS_VOICE_ID` | ElevenLabs → Voices → Malek → Voice ID: `0xo66lInov3PF52JwNt6` |
| `ELEVENLABS_MODEL_ID` | `eleven_multilingual_v2` |
| `OPENAI_API_KEY` | اختياري — للردود التوليدية الكاملة. إن تركته فارغاً يعمل الخادم بالإجابات الجاهزة + رد احتياطي واضح. |

5. بعد إضافة المتغيرات اضغط **Deployments → Redeploy** ليعيد Vercel النشر
   بالمتغيرات الجديدة.

## الخطوة 4 — الاختبار

1. افتح رابط Vercel (مثل `https://mkk-ai.vercel.app`).
2. جرّب الدردشة: اكتب «من أنت؟» — يجب أن يرد: «أنا مساعد ذكاء اصطناعي تم تصميمي من قبل مالك الخياط (malek alkhyat).»
3. جرّب زر **«مكالمة صوتية»** فوق صندوق الكتابة: وافق على الميكروفون،
   تحدث، ويجب أن يرد المساعد صوتياً بصوت مالك المستنسخ.
4. افتح Supabase → **Table Editor → visitor_messages** — يجب أن تظهر
   رسائل الزائر وردود المساعد.
5. افتح `https://<رابطك>/api/health` في المتصفح — يجب أن تظهر
   `elevenLabsConfigured: true` و `supabaseSavingConfigured: true`.

## التشغيل محلياً (اختياري)

```bash
npm install
cp .env.example .env   # ثم ضع القيم الحقيقية في .env (محلي فقط)
npm start              # يفتح على http://localhost:3000
```

بدون مفاتيح يعمل الخادم أيضاً: الدردشة تجيب عن الأسئلة الجاهزة برد
احتياطي واضح، و `/api/voice` يعيد خطأ 503 واضحاً، والحفظ يعيد
`saved: false` مع السبب — ولا يفشل أي طلب بسبب غياب المفاتيح.

## القيود المعروفة

- المكالمة الصوتية تحتاج متصفحاً يدعم التعرّف على الصوت
  (`SpeechRecognition` — Chrome على الحاسوب والهاتف). في المتصفحات غير
  الداعمة تظهر رسالة واضحة وتعمل الدردشة النصية.
- رصيد ElevenLabs يُستهلك مع كل رد صوتي للزوار؛ الخادم يحدّ الطلبات
  الصوتية بـ 10 في الدقيقة لكل زائر، لكن راقب الرصيد في لوحة ElevenLabs.
- بدون `OPENAI_API_KEY` (اختياري) لا توجد ردود توليدية كاملة؛ الخادم
  يجيب عن الأسئلة الجاهزة ويعطي رداً احتياطياً واضحاً لباقي الأسئلة.
- اشتراك ElevenLabs Starter يجب أن يبقى نشطاً ليستمر استخدام الصوت المستنسخ.
