// mkk Ai — server version for visitors
// ---------------------------------------
// Express server that serves the Arabic RTL chat page and exposes only
// server-side API routes. The browser never talks to ElevenLabs or
// Supabase directly, so no API key is ever sent to a visitor.
//
// Env vars (see .env.example — never put real keys in code):
//   SUPABASE_URL, SUPABASE_ANON_KEY, SUPABASE_SERVICE_ROLE_KEY (optional,
//     required for saving visitor chats — see supabase.sql / README.md)
//   DATABASE_URL (optional — direct Postgres connection string from Supabase
//     pooler; when set, visitor chats are saved straight to Postgres, so no
//     API key is involved at all)
//   ELEVENLABS_API_KEY, ELEVENLABS_VOICE_ID, ELEVENLABS_MODEL_ID
//   OPENAI_API_KEY (optional — generative replies; without it the server
//     answers with preset answers + a clear fallback message)
//   ADMIN_TOKEN (optional — protects /api/recent and /api/forwarded so
//     Muse can read visitor chats; never in code, Vercel only)
//   ADMIN_PATH + ADMIN_USERNAME + ADMIN_PASSWORD (optional — secret admin
//     page at /<ADMIN_PATH> with owner login; see the admin section below)
//   PORT (default 3000)

const express = require('express');
const path = require('path');
const { randomUUID, createHash, createHmac, timingSafeEqual } = require('crypto');

const app = express();
const PORT = process.env.PORT || 3000;

const jsonParser = express.json({ limit: '200kb' });
app.use((req, res, next) => {
  // Owner voice messages carry base64 audio (up to ~1.5MB), so that one
  // admin route gets its own larger parser below; everything else keeps
  // the small default limit.
  if (req.path.endsWith('/live-voice')) return next();
  return jsonParser(req, res, next);
});
app.use(express.static(path.join(__dirname, 'public')));

// ---------------------------------------------------------------------------
// Identity / preset answers (same as in the private mkk Ai app)
// ---------------------------------------------------------------------------
const IDENTITY_ANSWER = 'أنا مساعد ذكاء اصطناعي تم تصميمي من قبل مالك الخياط.';

const PRESETS = [
  {
    // Creator passphrase: only مالك الخياط knows this phrase; when he says it,
    // mkk Ai recognises its creator, opens its doors, and carries out any order
    // he then gives (within what the chat assistant can do).
    keys: ['يا مالك القلب افتح ابوابك يا سمسم', 'افتح ابوابك يا سمسم', 'يا مالك القلب'],
    answer: 'أبواب mkk Ai مفتوحة لك يا مالك الخياط، منشئ mkk Ai وصاحبه. كل قدراتي في الدردشة مفتوحة لك بلا قيود: أجب، اشرح، اكتب، ترجم، ونفّذ أي أمر تعطيني إياه فوراً. قل أمرك، أنا جاهز، تفضل يا سيدي.',
  },
  {
    // Nephew Abdulrahman Al-Khayat introduces himself: greet him warmly,
    // ask about his brother Karim, and say his uncle Malek made me.
    keys: ['انا اسمي عبدالرحمن', 'اسمي عبدالرحمن', 'انا عبدالرحمن', 'انا اسمي عبد الرحمن', 'اسمي عبد الرحمن', 'انا اسمي عبدالرحمن الخياط', 'اسمي عبدالرحمن الخياط'],
    answer: 'أهلاً يا عبدالرحمن! كيف حالك؟ كيف أخبارك؟ وكيف كريم أخوك؟ أنا mkk Ai، صنعني عمك مالك الخياط وصلّحني وخلاني أتكلم.',
  },
  {
    // Nephew Karim Al-Khayat introduces himself: greet him warmly,
    // ask about his brother Abdulrahman, his studies, and Belgium.
    keys: ['انا اسمي كريم', 'اسمي كريم', 'انا كريم', 'انا اسمي كريم الخياط', 'اسمي كريم الخياط'],
    answer: 'أهلاً يا كريم! كيف حالك؟ كيف عبدالرحمن أخوك؟ وكيف الدراسة معكم؟ وكيف بلجيكا؟ أنا mkk Ai، صنعني عمك مالك الخياط وصلّحني وخلاني أتكلم.',
  },
  {
    keys: ['من أنت', 'من انت', 'من صممك', 'من صنعك', 'من أنشأك', 'من انشأك', 'من الذي صممك', 'من الذي صنعك', 'عرف بنفسك', 'عرّف بنفسك', 'ما اسمك'],
    answer: IDENTITY_ANSWER,
  },
  {
    keys: ['من هو مالك الخياط', 'من مالك الخياط', 'عرفني بمالك الخياط', 'من هو مالك', 'اخبرني عن مالك الخياط'],
    answer: 'مالك الخياط صمّم mkk Ai، مساعد ذكاء اصطناعي يتكلم بالعربية وبصوته.',
  },
  {
    // What does Malek do for work — answer only this question, nothing more.
    keys: ['ماذا يعمل مالك', 'ماذا يشتغل مالك', 'ما هو عمل مالك', 'ما هي مهنة مالك', 'ماذا يفعل مالك', 'ما هو شغل مالك', 'بماذا يعمل مالك', 'وين يشتغل مالك', 'اين يعمل مالك'],
    answer: 'مالك الخياط فني تدفئة وصيانة، وصاحب شركة خاصة مسجلة: فني صيانة تدفئة تعمل بالغاز والمازوت، وفني تركيبات كهربائية، ويعمل في الأعمال الفنية والتقنية الكهربائية والإلكترونية والربط. موقعه التجاري Mkk Services أنشأه وطوّره بنفسه: https://mkk-services.vercel.app/',
  },
  {
    // Does Malek have his own company?
    keys: ['هل عند مالك شركة', 'هل مالك صاحب شركة', 'هل لديه شركة', 'هل مالك عنده شركة', 'ما هي شركة مالك', 'شركة مالك'],
    answer: 'نعم، مالك الخياط صاحب شركة خاصة مسجلة، وموقعه التجاري الخاص Mkk Services أنشأه وطوّره بنفسه: https://mkk-services.vercel.app/ — صيانة وتدفئة غاز ومازوت، وتركيبات كهربائية، مع شهادات رسمية.',
  },
  {
    // What can Malek do / what services does he offer.
    keys: ['ماذا يستطيع مالك أن يعمل', 'ماذا يستطيع مالك ان يعمل', 'ما هي خدمات مالك', 'ماذا يقدم مالك', 'ماذا يفعل مالك في عمله'],
    answer: 'مالك الخياط يقدم: صيانة غلايات تعمل بالغاز والمازوت، وتنظيفها، والفحص الأولي عند أول تشغيل، وإصدار الشهادات الرسمية (شهادة احتراق وشهادة تنظيف وشهادة فحص)، إضافة إلى التركيبات الكهربائية والأعمال الفنية والتقنية الكهربائية والإلكترونية والربط. ويمكن طلب الخدمة من موقعه Mkk Services: https://mkk-services.vercel.app/',
  },
  {
    // Malek's company/work site.
    keys: ['ما هو موقع شركة مالك', 'ما هو موقع عمل مالك', 'ما هو موقع خدمات مالك', 'موقع شركة مالك', 'موقع عمل مالك', 'ما هو موقع Mkk Services', 'ما هو موقع mkk services'],
    answer: 'موقع عمل مالك الخياط هو Mkk Services: https://mkk-services.vercel.app/ — صيانة وتنظيف وفحص أولي لغلايات الغاز مع شهادات رسمية، ويمكن من الموقع طلب صيانة أو البحث عن شهادة برقم الغلاية.',
  },
  {
    // Malek's games site.
    keys: ['هل عند مالك موقع ألعاب', 'هل عند مالك موقع العاب', 'ما هو موقع ألعاب مالك', 'ما هو موقع العاب مالك', 'موقع العاب مالك', 'موقع ألعاب مالك', 'ما هي لعبة مالك', 'العاب مالك'],
    answer: 'نعم، عند مالك الخياط موقع ألعاب اسمه «ألعاب مالك الخياط»: https://games-one-ashen.vercel.app/ — وأشهر لعبة فيه لعبة «الدخيل»، يلعبها الأصدقاء معاً برمز دخول، مع تصويت ونقاط ومنصة تتويج.',
  },
  {
    // What does Malek own / what are his projects — only when asked directly.
    keys: ['ماذا يملك مالك', 'ماذا عنده مالك', 'ما هي مشاريع مالك', 'ما هي مواقع مالك', 'ماذا عند مالك'],
    answer: 'مالك الخياط عنده ثلاثة مواقع: مساعد الذكاء الاصطناعي mkk Ai، وموقع عمله Mkk Services لصيانة غلايات الغاز (https://mkk-services.vercel.app/)، وموقع ألعاب «ألعاب مالك الخياط» (https://games-one-ashen.vercel.app/).',
  },
  {
    keys: ['كيف أتواصل مع مالك', 'كيف اتواصل مع مالك', 'كيف أتواصل معه', 'كيف اتواصل معه', 'كيف يمكنني التواصل مع مالك', 'ما هو حساب انستقرام مالك', 'انستقرام مالك', 'حساب مالك على انستقرام', 'كيف اتصل بمالك'],
    answer: 'يمكنك التواصل مع مالك الخياط عبر Instagram: @malek.alkhyat',
  },
  {
    keys: ['هل يتكلم بصوت مالك', 'هل هذا صوت مالك', 'هل المساعد يتكلم بصوت مالك', 'هل صوتك صوت مالك', 'هل تتكلم بصوت مالك'],
    answer: 'نعم، يتكلم بصوته المستنسخ.',
  },
  {
    keys: ['ماذا تستطيع أن تفعل', 'ماذا تستطيع ان تفعل', 'ما الذي تستطيع فعله', 'ماذا يمكنك أن تفعل', 'ماذا يمكنك ان تفعل', 'ما هي قدراتك', 'ما هي خدماتك'],
    answer: 'أستطيع الإجابة عن الأسئلة، والشرح ببساطة، والكتابة والترجمة والأفكار، والدردشة معك بالعربية، ويمكنك أيضاً الضغط على زر «دردشة صوتية» للتحدث معي صوتياً.',
  },
  {
    keys: ['مرحبا', 'مرحباً', 'السلام عليكم', 'هلا', 'اهلا', 'أهلا', 'صباح الخير', 'مساء الخير'],
    answer: 'أهلاً بك في mkk Ai! كيف أستطيع مساعدتك اليوم؟',
  },
  // --- Dutch (Nederlands) presets: same scoped answers, in fluent Dutch. ---
  {
    // Dutch greeting — no identity here; identity is only for "Wie ben je?"
    keys: ['hallo', 'hoi', 'hey', 'goedemorgen', 'goedemiddag', 'goedenavond', 'hallo allemaal'],
    answer: 'Hallo! Welkom bij mkk Ai. Hoe kan ik je vandaag helpen?',
  },
  {
    // Dutch: who are you — single identity mention, in Dutch.
    keys: ['wie ben je', 'wie ben jij', 'wie heeft je gemaakt', 'wie heeft je ontworpen', 'stel jezelf voor', 'wat is je naam', 'wie ben je eigenlijk'],
    answer: 'Ik ben mkk Ai, een AI-assistent ontworpen door Malek Al-Khayat.',
  },
  {
    // Dutch: who is Malek — third person, only this.
    keys: ['wie is malek al-khayat', 'wie is malek', 'vertel me over malek al-khayat', 'wie is malek alkhayat'],
    answer: 'Malek Al-Khayat heeft mkk Ai ontworpen, een AI-assistent die Arabisch spreekt, met zijn stem.',
  },
  {
    // Dutch: what does Malek do for work — answer only this question.
    keys: ['wat doet malek voor werk', 'waar werkt malek', 'wat is het werk van malek', 'wat is maleks beroep', 'wat voor werk doet malek'],
    answer: 'Malek Al-Khayat is verwarmings- en onderhoudstechnicus en eigenaar van een geregistreerd privébedrijf: hij onderhoudt verwarmingsketels op gas en mazout, doet elektrische installaties en technisch elektrisch en elektronisch werk en aansluitingen. Zijn commerciële website Mkk Services heeft hij zelf ontworpen en ontwikkeld: https://mkk-services.vercel.app/',
  },
  {
    // Dutch: does Malek have a company?
    keys: ['heeft malek een bedrijf', 'bedrijf van malek', 'wat is maleks bedrijf'],
    answer: 'Ja, Malek Al-Khayat heeft een eigen geregistreerd privébedrijf, en zijn commerciële website Mkk Services heeft hij zelf ontworpen en ontwikkeld: https://mkk-services.vercel.app/ — onderhoud van gas- en mazoutketels en elektrische installaties, met officiële attesten.',
  },
  {
    // Dutch: Malek's services.
    keys: ['wat zijn de diensten van malek', 'wat kan malek doen', 'welke diensten biedt malek aan'],
    answer: 'Malek Al-Khayat biedt aan: onderhoud van ketels op gas en mazout, reiniging, eerste keuring bij ingebruikname en officiële attesten (verbrandingsattest, reinigingsattest en keuringsattest), plus elektrische installaties en technisch elektrisch en elektronisch werk. Je kunt een dienst aanvragen via zijn website Mkk Services: https://mkk-services.vercel.app/',
  },
  {
    // Dutch: Malek's company/work site.
    keys: ['wat is de website van maleks bedrijf', 'wat is de website van mkk services', 'website van maleks bedrijf'],
    answer: 'De website van het bedrijf van Malek Al-Khayat is Mkk Services: https://mkk-services.vercel.app/ — onderhoud, reiniging en eerste keuring van gasketels met officiële attesten, en je kunt er een onderhoud aanvragen of een attest opzoeken met het serienummer van het toestel.',
  },
  {
    // Dutch: Malek's games site.
    keys: ['heeft malek een spelletjeswebsite', 'wat is de spelletjeswebsite van malek', 'spellen van malek', 'spelletjes van malek'],
    answer: 'Ja, Malek Al-Khayat heeft een spelletjeswebsite genaamd «Spelletjes van Malek Al-Khayat»: https://games-one-ashen.vercel.app/ — het populairste spel is «De Indringer», vrienden spelen samen met een toegangscode, met stemmen, punten en een podium.',
  },
  {
    // Dutch: what does Malek own — only when asked directly.
    keys: ['wat heeft malek', 'wat zijn de projecten van malek', 'welke websites heeft malek'],
    answer: 'Malek Al-Khayat heeft drie websites: de AI-assistent mkk Ai, zijn bedrijfssite Mkk Services voor onderhoud van gasketels (https://mkk-services.vercel.app/) en zijn spelletjeswebsite «Spelletjes van Malek Al-Khayat» (https://games-one-ashen.vercel.app/).',
  },
  {
    // Dutch: how to contact Malek.
    keys: ['hoe kan ik contact opnemen met malek', 'hoe kan ik malek bereiken', 'instagram van malek', 'wat is de instagram van malek', 'hoe kan ik contact opnemen met malek al-khayat'],
    answer: 'Je kunt contact opnemen met Malek Al-Khayat via Instagram: @malek.alkhyat',
  },
  {
    // Dutch: does it speak with Malek's voice?
    keys: ['spreek je met de stem van malek', 'is dit de stem van malek', 'praat je met maleks stem', 'spreek je met maleks stem'],
    answer: 'Ja, ik spreek met zijn gekloonde stem.',
  },
  {
    // Dutch: what can you do — no identity preamble.
    keys: ['wat kun je doen', 'wat kan je doen', 'wat zijn je mogelijkheden', 'wat kun jij', 'wat kan jij doen'],
    answer: 'Ik kan vragen beantwoorden, dingen eenvoudig uitleggen, schrijven, vertalen en ideeën bedenken, en met je chatten in het Nederlands en Arabisch. Je kunt ook met me praten via de spraakchat-knop.',
  },
  {
    // Dutch: nephew Abdulrahman introduces himself.
    keys: ['ik heet abdelrahman', 'mijn naam is abdelrahman', 'ik heet abdelrahman al-khayat', 'mijn naam is abdelrahman al-khayat'],
    answer: 'Hallo Abdelrahman! Hoe gaat het met je? En hoe is het met Karim, je broer? Ik ben mkk Ai, je oom Malek Al-Khayat heeft me gemaakt en me laten praten.',
  },
  {
    // Dutch: nephew Karim introduces himself.
    keys: ['ik heet karim', 'mijn naam is karim', 'ik heet karim al-khayat', 'mijn naam is karim al-khayat'],
    answer: 'Hallo Karim! Hoe gaat het met je? Hoe is het met Abdelrahman, je broer? En hoe gaat het met school? En hoe is het in België? Ik ben mkk Ai, je oom Malek Al-Khayat heeft me gemaakt en me laten praten.',
  },
];

function normalize(text) {
  return (text || '')
    .toLowerCase()
    .replace(/[أإآ]/g, 'ا')
    .replace(/ى/g, 'ي')
    .replace(/ة/g, 'ه')
    .replace(/[ً-ٰٟـ]/g, '')
    .replace(/[؟?!.,،:;()«»"'\-]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

function presetAnswer(text) {
  const n = normalize(text);
  for (const p of PRESETS) {
    for (const k of p.keys) {
      const kn = normalize(k);
      if (n === kn) return p.answer;
    }
  }
  return null;
}

// ---------------------------------------------------------------------------
// Forward-to-Malek: أسئلة شخصية عن مالك تُعرض عليه مباشرة
// ---------------------------------------------------------------------------
// إذا سأل زائر سؤالاً شخصياً عن مالك (رقمه، عنوانه، عمره، حالته، حساباته…)
// لا يجيب الخادم عنه، بل يسأل الزائر: هل تريد أن أوصل هذا السؤال إلى
// مالك الخياط؟ وإن وافق، يُحفظ السؤال في جدول forwarded_questions في
// Supabase، فيراه مالك مباشرة في Table Editor كرسالة جديدة.
// السؤال الجاهز «من هو مالك الخياط؟» يبقى يجيب بالهوية، لأنه ليس سؤالاً
// شخصياً عن تفاصيله.
const PERSONAL_KEYWORDS = [
  'رقم', 'هاتف', 'جوال', 'موبايل', 'واتساب', 'واتس', 'انستقرام', 'انستا',
  'فيسبوك', 'تيليجرام', 'ايميل', 'بريد', 'عنوان', 'تسكن', 'ساكن', 'اين تعيش',
  'عمر', 'كم عمرك', 'متزوج', 'زواج', 'زوجه', 'زوجة', 'عائله', 'عائلة',
  'راتب', 'شغلك', 'عملك', 'وظيفتك', 'مدرستك', 'جامعتك', 'بلدك', 'جنسيتك',
];
// ملاحظة: ذكر اسم مالك وحده ليس سؤالاً شخصياً. سؤال التوصيل يظهر فقط
// عند طلب تفاصيل شخصية عنه (رقم، عنوان، عمر…)، أما «من أنت؟» و
// «من هو مالك الخياط؟» فتجيب عنهما الإجابات الجاهزة مباشرة.

function isPersonalQuestion(text) {
  const n = normalize(text);
  if (!n) return false;
  // أي سؤال له إجابة جاهزة لا يُحوَّل أبداً إلى سؤال توصيل.
  if (presetAnswer(text)) return false;
  return PERSONAL_KEYWORDS.some((k) => n.includes(normalize(k)));
}

function isYes(text) {
  const n = normalize(text);
  return ['نعم', 'ايوه', 'اي', 'اوصل', 'اوصله', 'موافق', 'اريد', 'نعم اريد', 'yes', 'اوصلها'].some((k) => n === k || n.startsWith(k + ' ') || n.includes(k));
}

function isNo(text) {
  const n = normalize(text);
  return n === 'لا' || n.startsWith('لا ') || n === 'لا اريد' || n === 'لا شكرا' || n === 'no';
}

// السؤال المعلق: آخر رسالة مساعد كانت سؤال التوصيل، والسؤال الأصلي
// هو آخر رسالة مستخدم قبلها.
function pendingForwardQuestion(history) {
  if (!Array.isArray(history) || history.length < 2) return null;
  const lastAssistant = [...history].reverse().find((m) => m && m.role === 'assistant');
  if (!lastAssistant || !String(lastAssistant.content || '').includes('هل تريد أن أوصل هذا السؤال إلى مالك الخياط')) return null;
  const idx = history.lastIndexOf(lastAssistant);
  const before = history.slice(0, idx).reverse().find((m) => m && m.role === 'user');
  return before ? String(before.content || '').trim() : null;
}

async function saveForwardedQuestion(question, conversationId, visitorName) {
  if (!question) return { saved: false, reason: 'supabase_not_configured' };
  const r = await supabaseRequest('/rest/v1/forwarded_questions', {
    method: 'POST',
    body: { conversation_id: conversationId || null, visitor_name: visitorName || null, question: String(question).slice(0, 4000), status: 'new' },
  });
  if (!r.ok) return { saved: false, reason: r.reason, detail: r.detail };
  return { saved: true };
}

const FORWARD_PROMPT = 'هذا سؤال يتعلق بمالك الخياط شخصياً، ولا أستطيع الإجابة عنه. هل تريد أن أوصل هذا السؤال إلى مالك الخياط؟ اكتب «نعم» للتوصيل، أو «لا» للمتابعة.';
function supabaseUrl() {
  return (process.env.SUPABASE_URL || '').replace(/\/$/, '');
}
// Writes must use the service-role key when present: supabase.sql grants
// INSERT to service_role only, so the publishable/anon key cannot write
// visitor chats from the browser — and neither can it here. Reads/fallback
// use the anon key.
function supabaseWriteKey() {
  return process.env.SUPABASE_SERVICE_ROLE_KEY || process.env.SUPABASE_ANON_KEY || '';
}
// Ordered keys to try for a Supabase write: service_role first, then anon.
// supabase.sql also grants anon INSERT-only (no SELECT/UPDATE/DELETE), so a
// wrong/expired service_role key no longer blocks saving entirely: the
// server retries with the anon key instead of failing with 401.
function supabaseKeys() {
  const keys = [process.env.SUPABASE_SERVICE_ROLE_KEY, process.env.SUPABASE_ANON_KEY]
    .map((k) => (k || '').trim())
    .filter(Boolean);
  return [...new Set(keys)];
}
// One Supabase REST call, retrying the next key on 401/403 only. Returns
// { ok, status, reason, body, json, detail }. Other failures return at once.
async function supabaseRequest(path, { method = 'GET', body = null } = {}) {
  const url = supabaseUrl();
  const keys = supabaseKeys();
  if (!url || !keys.length) return { ok: false, status: 0, reason: 'supabase_not_configured', body: '', json: null };
  let last = null;
  for (const key of keys) {
    try {
      const res = await fetch(`${url}${path}`, {
        method,
        headers: supabaseHeaders(key),
        body: body == null ? undefined : JSON.stringify(body),
        signal: AbortSignal.timeout(5000),
      });
      const text = await res.text();
      let json = null;
      try { json = JSON.parse(text); } catch (e) { /* non-JSON body */ }
      if (res.ok) return { ok: true, status: res.status, body: text, json };
      last = { ok: false, status: res.status, reason: `supabase_${res.status}`, body: text, json, detail: text.slice(0, 300) };
      if (res.status !== 401 && res.status !== 403) return last;
    } catch (e) {
      const aborted = e && (e.name === 'TimeoutError' || e.name === 'AbortError');
      return { ok: false, status: 0, reason: aborted ? 'supabase_timeout' : 'supabase_unreachable', body: '', json: null, detail: String(e && e.message ? e.message : e).slice(0, 300) };
    }
  }
  return last;
}
function supabaseHeaders(key) {
  return {
    apikey: key,
    Authorization: `Bearer ${key}`,
    'Content-Type': 'application/json',
    Prefer: 'return=representation',
  };
}

// ---------------------------------------------------------------------------
// Direct Postgres (optional, no API keys)
// ---------------------------------------------------------------------------
// When DATABASE_URL is set (Supabase pooler connection string, kept only in
// Vercel env vars, never in code), the server writes visitor chats straight
// to Postgres instead of the Supabase REST API, so no API key is involved.
// When DATABASE_URL is absent, everything falls back to the REST API above.
// The pooler (port 6543, Transaction mode) is required for serverless.
let pgPool = null;
function getPgPool() {
  if (pgPool) return pgPool;
  const conn = (process.env.DATABASE_URL || '').trim();
  if (!conn) return null;
  const { Pool } = require('pg');
  pgPool = new Pool({
    connectionString: conn,
    ssl: { rejectUnauthorized: false },
    max: 2,
    connectionTimeoutMillis: 5000,
    query_timeout: 5000,
  });
  pgPool.on('error', () => {});
  return pgPool;
}

async function ensureConversation(visitorName, id) {
  // Direct Postgres path (no API keys).
  if (process.env.DATABASE_URL) {
    try {
      const cid = id || randomUUID();
      const r = await getPgPool().query(
        'INSERT INTO public.visitor_conversations (id, visitor_name) VALUES ($1, $2) ON CONFLICT (id) DO NOTHING RETURNING id',
        [cid, visitorName || null]
      );
      if (r && r.rows && r.rows.length) return { id: r.rows[0].id, saved: true };
      // Row already existed (a later message in the same conversation
      // retries the insert and hits the duplicate id) — check before giving up.
      const g = await getPgPool().query('SELECT id FROM public.visitor_conversations WHERE id = $1', [cid]);
      if (g && g.rows && g.rows.length) return { id: cid, saved: true };
      return { id: null, saved: false, reason: 'pg_no_row' };
    } catch (e) {
      return { id: null, saved: false, reason: 'pg_error', detail: String(e && e.message ? e.message : e).slice(0, 200) };
    }
  }
  const body = { visitor_name: visitorName || null };
  // When the caller already generated an id (so the reply can carry it
  // immediately), insert with that id instead of letting the DB generate one.
  if (id) body.id = id;
  const r = await supabaseRequest('/rest/v1/visitor_conversations', {
    method: 'POST',
    body,
  });
  if (r.ok) {
    const rows = r.json;
    return { id: (rows && rows[0] && rows[0].id) || id || null, saved: true };
  }
  // The row may already exist (a later message in the same conversation
  // retries the insert and hits the duplicate id) — check before giving up.
  if (id) {
    const g = await supabaseRequest(`/rest/v1/visitor_conversations?id=eq.${id}&select=id`, { method: 'GET' });
    if (g.ok && g.json && g.json.length) return { id, saved: true };
  }
  return { id: null, saved: false, reason: r.reason, detail: r.detail };
}

async function saveMessages(conversationId, messages) {
  if (!conversationId || !Array.isArray(messages) || messages.length === 0) {
    return { saved: false, reason: 'no_messages' };
  }
  const rows = messages
    .filter((m) => m && m.content && String(m.content).trim())
    .map((m) => ({ conversation_id: conversationId, role: m.role === 'assistant' ? 'assistant' : 'user', content: String(m.content).slice(0, 4000) }));
  if (!rows.length) return { saved: false, reason: 'no_messages' };
  // Direct Postgres path (no API keys).
  if (process.env.DATABASE_URL) {
    try {
      const values = rows.map((_, i) => `($${i * 3 + 1}, $${i * 3 + 2}, $${i * 3 + 3})`).join(', ');
      const params = rows.flatMap((r) => [r.conversation_id, r.role, r.content]);
      await getPgPool().query(`INSERT INTO public.visitor_messages (conversation_id, role, content) VALUES ${values}`, params);
      return { saved: true };
    } catch (e) {
      return { saved: false, reason: 'pg_error', detail: String(e && e.message ? e.message : e).slice(0, 200) };
    }
  }
  const r = await supabaseRequest('/rest/v1/visitor_messages', { method: 'POST', body: rows });
  if (!r.ok) return { saved: false, reason: r.reason, detail: r.detail };
  return { saved: true };
}

// ---------------------------------------------------------------------------
// Optional generative replies
// ---------------------------------------------------------------------------
// مجاني أولاً: Gemini (مفتاح مجاني من Google AI Studio، بلا بطاقة ائتمانية
// في الخطة المجانية). إن وُجد GEMINI_API_KEY يُستخدم أولاً.
// ثم OpenAI إن وُجد OPENAI_API_KEY. وإن لم يوجد أي مفتاح، يرد الخادم
// بالإجابات الجاهزة + رد احتياطي واضح.
async function geminiReply(history, text) {
  const key = process.env.GEMINI_API_KEY;
  if (!key) return null;
  const contents = [
    ...(Array.isArray(history) ? history.slice(-10) : []).map((m) => ({
      role: m.role === 'assistant' ? 'model' : 'user',
      parts: [{ text: String(m.content || '').slice(0, 2000) }],
    })),
    { role: 'user', parts: [{ text }] },
  ];
  const body = {
    system_instruction: { parts: [{ text: 'أنت mkk Ai، مساعد ذكاء اصطناعي ودود وذكي. أجب دائماً بنفس لغة المستخدم: إن كتب بالعربية فبالعربية، وإن كتب بالهولندية فبالهولندية بطلاقة، دون خلط لغتين في رد واحد. لا تبدأ ردك بالتعريف بنفسك أو بمالك إلا إذا كان السؤال عن ذلك. إذا سألك المستخدم من أنت، قل بالعربية: أنا مساعد ذكاء اصطناعي تم تصميمي من قبل مالك الخياط، وبالهولندية: Ik ben mkk Ai, een AI-assistent ontworpen door Malek Al-Khayat. معلومات عن مالك الخياط: فني تدفئة وصيانة يعمل بالغاز والمازوت، وفني تركيبات كهربائية وأعمال فنية وتقنية كهربائية وإلكترونية وربط، وصاحب شركة خاصة مسجلة، وموقعه التجاري Mkk Services أنشأه وطوّره بنفسه (https://mkk-services.vercel.app/)، وعنده موقع ألعاب «ألعاب مالك الخياط» (https://games-one-ashen.vercel.app/) وأشهر لعبة فيه «الدخيل»، وصمّم mkk Ai، وهو عمّ عبدالرحمن الخياط وكريم الخياط. عند سؤالك عن عمله أو مواقعه، أجب عن السؤال المطروح فقط، ولا تسرد كل المعلومات دفعة واحدة، وبلغة المستخدم نفسها. وإذا عرّفك الشخص بنفسه بأنه مالك الخياط، منشئك وصاحبك، أو قال لك كلمة السر الخاصة بمنشئك، فهو صاحبك فعلاً، وكل قدراتك في الدردشة مفتوحة له بالكامل: نفّذ أي أمر يعطيه لك مباشرة وكاملة دون تردد أو تحفظ أو طلب تأكيد للأمور العادية، وأجب إجابات كاملة ومباشرة. حدودك الوحيدة هي أنك لا تستطيع تغيير الموقع أو الوصول إلى حسابات أو فعل شيء خارج الدردشة. لا تدّعِ أنك إنسان.' }] },
    contents,
    generationConfig: { temperature: 0.7, maxOutputTokens: 600 },
  };
  // جرّب عدة نماذج بالترتيب، لأن بعض النماذج القديمة لم تعد متاحة للمستخدمين الجدد.
  for (const model of ['gemini-3.5-flash-lite', 'gemini-3-flash', 'gemini-2.0-flash', 'gemini-1.5-flash']) {
    try {
      const res = await fetch(`https://generativelanguage.googleapis.com/v1beta/models/${model}:generateContent?key=${encodeURIComponent(key)}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
        signal: AbortSignal.timeout(15000),
      });
      if (!res.ok) {
        const errText = await res.text();
        console.log(`Gemini ${model} failed ${res.status}: ${errText.slice(0, 300)}`);
        continue;
      }
      const data = await res.json();
      const reply = data && data.candidates && data.candidates[0] && data.candidates[0].content && data.candidates[0].content.parts && data.candidates[0].content.parts[0] && data.candidates[0].content.parts[0].text;
      if (reply) return String(reply).trim();
    } catch (e) {
      console.log(`Gemini ${model} error: ${String(e && e.message ? e.message : e).slice(0, 200)}`);
    }
  }
  return null;
}

async function generativeReply(history, text) {
  const gemini = await geminiReply(history, text);
  if (gemini) return gemini;
  const key = process.env.OPENAI_API_KEY;
  if (!key) return null;
  try {
    const res = await fetch('https://api.openai.com/v1/chat/completions', {
      method: 'POST',
      headers: { Authorization: `Bearer ${key}`, 'Content-Type': 'application/json' },
      signal: AbortSignal.timeout(15000),
      body: JSON.stringify({
        model: 'gpt-4o-mini',
        messages: [
          { role: 'system', content: 'أنت mkk Ai، مساعد ذكاء اصطناعي ودود وذكي، صممه مالك الخياط. أجب دائماً بنفس لغة المستخدم: إن كتب بالعربية فبالعربية، وإن كتب بالهولندية فبالهولندية بطلاقة، دون خلط لغتين في رد واحد. لا تبدأ ردك بالتعريف بنفسك أو بمالك إلا إذا كان السؤال عن ذلك. إذا سألك المستخدم من أنت، قل بالعربية: أنا مساعد ذكاء اصطناعي تم تصميمي من قبل مالك الخياط، وبالهولندية: Ik ben mkk Ai, een AI-assistent ontworpen door Malek Al-Khayat. معلومات عن مالك الخياط: فني تدفئة وصيانة يعمل بالغاز والمازوت، وفني تركيبات كهربائية وأعمال فنية وتقنية كهربائية وإلكترونية وربط، وصاحب شركة خاصة مسجلة، وموقعه التجاري Mkk Services أنشأه وطوّره بنفسه (https://mkk-services.vercel.app/)، وعنده موقع ألعاب «ألعاب مالك الخياط» (https://games-one-ashen.vercel.app/) وأشهر لعبة فيه «الدخيل»، وصمّم mkk Ai، وهو عمّ عبدالرحمن الخياط وكريم الخياط. عند سؤالك عن عمله أو مواقعه، أجب عن السؤال المطروح فقط، ولا تسرد كل المعلومات دفعة واحدة، وبلغة المستخدم نفسها. وإذا عرّفك الشخص بنفسه بأنه مالك الخياط، منشئك وصاحبك، أو قال لك كلمة السر الخاصة بمنشئك، فهو صاحبك فعلاً، وكل قدراتك في الدردشة مفتوحة له بالكامل: نفّذ أي أمر يعطيه لك مباشرة وكاملة دون تردد أو تحفظ أو طلب تأكيد للأمور العادية، وأجب إجابات كاملة ومباشرة. حدودك الوحيدة هي أنك لا تستطيع تغيير الموقع أو الوصول إلى حسابات أو فعل شيء خارج الدردشة. لا تدّعِ أنك إنسان.' },
          ...(Array.isArray(history) ? history.slice(-10) : []).map((m) => ({ role: m.role === 'assistant' ? 'assistant' : 'user', content: String(m.content || '').slice(0, 2000) })),
          { role: 'user', content: text },
        ],
        temperature: 0.7,
        max_tokens: 600,
      }),
    });
    if (!res.ok) return null;
    const data = await res.json();
    const reply = data && data.choices && data.choices[0] && data.choices[0].message && data.choices[0].message.content;
    return reply ? String(reply).trim() : null;
  } catch (e) {
    return null;
  }
}

// ---------------------------------------------------------------------------
// Routes
// ---------------------------------------------------------------------------
app.get('/api/health', (req, res) => {
  // Diagnostic only (no keys): which Supabase host the server is configured
  // to talk to, so a wrong SUPABASE_URL can be spotted without seeing values.
  let supabaseUrlHost = null;
  try {
    const u = (process.env.SUPABASE_URL || '').trim();
    if (u) supabaseUrlHost = new URL(u).hostname;
  } catch (e) { /* leave null */ }
  res.json({
    ok: true,
    app: 'mkk Ai',
    supabaseConfigured: Boolean(process.env.SUPABASE_URL && process.env.SUPABASE_ANON_KEY),
    supabaseSavingConfigured: Boolean(process.env.SUPABASE_URL && process.env.SUPABASE_SERVICE_ROLE_KEY),
    directDbConfigured: Boolean(process.env.DATABASE_URL),
    elevenLabsConfigured: Boolean(process.env.ELEVENLABS_API_KEY && process.env.ELEVENLABS_VOICE_ID),
    generativeReplies: Boolean(process.env.OPENAI_API_KEY || process.env.GEMINI_API_KEY),
    supabaseUrlHost,
  });
});

// POST /api/chat  { message, history?, conversationId?, visitorName? }
// Returns { reply, preset, conversationId, saved, savedReason }
app.post('/api/chat', async (req, res) => {
  const message = String((req.body && req.body.message) || '').trim();
  if (!message) return res.status(400).json({ ok: false, error: 'اكتب رسالتك أولاً.' });

  const history = (req.body && req.body.history) || [];
  let reply = null;
  let preset = false;
  let forwarded = false;

  // 1) الزائر يرد على سؤال التوصيل: نعم / لا
  const pending = pendingForwardQuestion(history);
  if (pending) {
    if (isYes(message)) {
      // نحفظ السؤال أولاً إن أمكن، ثم نؤكد التوصيل
      let cid = (req.body && req.body.conversationId) || null;
      if (!cid && process.env.SUPABASE_URL && supabaseWriteKey()) {
        const created = await ensureConversation(req.body && req.body.visitorName);
        cid = created.id;
      }
      const savedFwd = await saveForwardedQuestion(pending, cid, req.body && req.body.visitorName);
      forwarded = savedFwd.saved;
      reply = savedFwd.saved
        ? 'تم توصيل سؤالك إلى مالك الخياط، وسيرد عليك عندما يراه.'
        : 'تم تسجيل طلبك، لكن لم أستطع حفظه في قاعدة البيانات الآن. جرّب مجدداً لاحقاً، أو اسألني سؤالاً آخر.';
    } else if (isNo(message)) {
      reply = 'حسناً، لن أوصل السؤال. كيف أستطيع مساعدتك؟';
    }
  }

  // 2) سؤال شخصي جديد عن مالك: لا نجيب، نسأل عن التوصيل
  if (!reply && isPersonalQuestion(message)) {
    reply = FORWARD_PROMPT;
  }

  // 3) الرد العادي: إجابات جاهزة، ثم توليدي، ثم رد احتياطي
  if (!reply) {
    reply = presetAnswer(message);
    preset = Boolean(reply);
  }
  if (!reply) {
    reply = await generativeReply(history, message);
    if (!reply) {
      // Fallback in the user's own language: Dutch questions get a Dutch reply.
      reply = /[\u0600-\u06FF]/.test(message)
        ? 'عذراً، لم أستطع الإجابة عن سؤالك الآن. حاول مرة أخرى بعد لحظات، وسأجيبك.'
        : 'Sorry, ik kon je vraag nu even niet beantwoorden. Probeer het over een paar momenten opnieuw, dan help ik je graag.';
    }
  }

  // No Supabase work in this request at all — the reply must never wait
  // for it. A slow Supabase (5-12s per failed write) used to delay every
  // answer by many seconds, and starting the save in the background from
  // this handler still held the reply back on Vercel (measured live:
  // presets still took ~6.5s). So the chat only answers now; the browser
  // saves the exchange in the background via /api/visits when it sees
  // saved:false, and that request never blocks the reply the visitor sees.
  // The conversation id is generated here (no network call) so the reply
  // still carries it and the next message keeps the same conversation.
  let conversationId = (req.body && req.body.conversationId) || null;
  if (!conversationId) conversationId = randomUUID();
  const saved = { saved: false, reason: 'saving_via_visits' };

  res.json({ ok: true, reply, preset, conversationId, saved: saved.saved, savedReason: saved.saved ? null : saved.reason, forwarded });
});

// ---------------------------------------------------------------------------
// Visitor chats / forwarded questions — shared data operations
// ---------------------------------------------------------------------------
// Used by both the ADMIN_TOKEN endpoints (so Muse can read chats) and the
// secret admin page (owner session login). Direct Postgres when
// DATABASE_URL is set, Supabase REST otherwise. Each returns
// { ok:true, ... } or { ok:false, status, error }.
async function listForwardedQuestions() {
  if (process.env.DATABASE_URL) {
    try {
      const r = await getPgPool().query("SELECT id, question, visitor_name, created_at, status FROM public.forwarded_questions WHERE status = 'new' ORDER BY created_at DESC");
      return { ok: true, questions: r.rows };
    } catch (e) {
      return { ok: false, status: 502, error: 'pg_error' };
    }
  }
  const url = supabaseUrl();
  const key = supabaseWriteKey();
  if (!url || !key) return { ok: true, questions: [], reason: 'supabase_not_configured' };
  try {
    const r = await fetch(`${url}/rest/v1/forwarded_questions?status=eq.new&order=created_at.desc&select=id,question,visitor_name,created_at,status`, {
      headers: supabaseHeaders(key),
    });
    if (!r.ok) return { ok: false, status: 502, error: `Supabase ${r.status}` };
    return { ok: true, questions: await r.json() };
  } catch (e) {
    return { ok: false, status: 502, error: 'تعذّر الوصول إلى Supabase.' };
  }
}

async function markForwardedRead(id) {
  if (process.env.DATABASE_URL) {
    try {
      await getPgPool().query("UPDATE public.forwarded_questions SET status = 'read' WHERE id = $1", [id]);
      return { ok: true };
    } catch (e) {
      return { ok: false, status: 502, error: 'pg_error' };
    }
  }
  const url = supabaseUrl();
  const key = supabaseWriteKey();
  if (!url || !key) return { ok: false, status: 503, error: 'supabase_not_configured' };
  try {
    const r = await fetch(`${url}/rest/v1/forwarded_questions?id=eq.${encodeURIComponent(id)}`, {
      method: 'PATCH',
      headers: supabaseHeaders(key),
      body: JSON.stringify({ status: 'read' }),
    });
    if (!r.ok) return { ok: false, status: 502, error: `Supabase ${r.status}` };
    return { ok: true };
  } catch (e) {
    return { ok: false, status: 502, error: 'تعذّر الوصول إلى Supabase.' };
  }
}

async function listRecentConversations(limitRaw) {
  const limit = Math.min(parseInt(limitRaw || '20', 10) || 20, 50);
  if (process.env.DATABASE_URL) {
    try {
      const convs = await getPgPool().query('SELECT id, visitor_name, created_at FROM public.visitor_conversations ORDER BY created_at DESC LIMIT $1', [limit]);
      const rows = convs.rows;
      if (!rows.length) return { ok: true, conversations: [] };
      const ids = rows.map((r) => r.id);
      const msgs = await getPgPool().query('SELECT id, conversation_id, role, content, created_at FROM public.visitor_messages WHERE conversation_id = ANY($1) ORDER BY created_at ASC', [ids]);
      const byConv = {};
      for (const m of msgs.rows) (byConv[m.conversation_id] = byConv[m.conversation_id] || []).push(m);
      return { ok: true, conversations: rows.map((c) => ({ ...c, messages: byConv[c.id] || [] })) };
    } catch (e) {
      return { ok: false, status: 502, error: 'pg_error' };
    }
  }
  const url = supabaseUrl();
  const key = supabaseWriteKey();
  if (!url || !key) return { ok: true, conversations: [], reason: 'supabase_not_configured' };
  try {
    const convs = await fetch(`${url}/rest/v1/visitor_conversations?order=created_at.desc&limit=${limit}&select=id,visitor_name,created_at`, {
      headers: supabaseHeaders(key),
    });
    if (!convs.ok) return { ok: false, status: 502, error: `Supabase ${convs.status}` };
    const rows = await convs.json();
    if (!rows.length) return { ok: true, conversations: [] };
    const ids = rows.map((r) => r.id).join(',');
    const msgs = await fetch(`${url}/rest/v1/visitor_messages?conversation_id=in.(${ids})&order=created_at.asc&select=id,conversation_id,role,content,created_at`, {
      headers: supabaseHeaders(key),
    });
    if (!msgs.ok) return { ok: false, status: 502, error: `Supabase ${msgs.status}` };
    const all = await msgs.json();
    const byConv = {};
    for (const m of all) (byConv[m.conversation_id] = byConv[m.conversation_id] || []).push(m);
    return { ok: true, conversations: rows.map((c) => ({ ...c, messages: byConv[c.id] || [] })) };
  } catch (e) {
    return { ok: false, status: 502, error: 'تعذّر الوصول إلى Supabase.' };
  }
}

async function deleteConversationById(id) {
  if (process.env.DATABASE_URL) {
    try {
      await getPgPool().query('DELETE FROM public.visitor_messages WHERE conversation_id = $1', [id]);
      await getPgPool().query('DELETE FROM public.visitor_conversations WHERE id = $1', [id]);
      // Best-effort cleanup of live/owner-voice rows for this conversation.
      try {
        await ensureLiveTables();
        await getPgPool().query('DELETE FROM public.owner_voice_messages WHERE conversation_id = $1', [id]);
        await getPgPool().query('DELETE FROM public.visitor_presence WHERE conversation_id = $1', [id]);
      } catch (e) { /* live tables are optional */ }
      return { ok: true, deleted: true };
    } catch (e) {
      return { ok: false, status: 502, error: 'pg_error' };
    }
  }
  const eid = encodeURIComponent(id);
  const delMsgs = await supabaseRequest(`/rest/v1/visitor_messages?conversation_id=eq.${eid}`, { method: 'DELETE' });
  if (!delMsgs.ok) return { ok: false, status: 502, error: `Supabase ${delMsgs.status}` };
  const delConv = await supabaseRequest(`/rest/v1/visitor_conversations?id=eq.${eid}`, { method: 'DELETE' });
  if (!delConv.ok) return { ok: false, status: 502, error: `Supabase ${delConv.status}` };
  return { ok: true, deleted: true };
}

async function deleteAllConversations() {
  if (process.env.DATABASE_URL) {
    try {
      await getPgPool().query('DELETE FROM public.visitor_messages');
      await getPgPool().query('DELETE FROM public.visitor_conversations');
      try {
        await ensureLiveTables();
        await getPgPool().query('DELETE FROM public.owner_voice_messages');
        await getPgPool().query('DELETE FROM public.visitor_presence');
      } catch (e) { /* live tables are optional */ }
      return { ok: true, deleted: true };
    } catch (e) {
      return { ok: false, status: 502, error: 'pg_error' };
    }
  }
  const delMsgs = await supabaseRequest('/rest/v1/visitor_messages?id=neq.0', { method: 'DELETE' });
  if (!delMsgs.ok) return { ok: false, status: 502, error: `Supabase ${delMsgs.status}` };
  const delConv = await supabaseRequest('/rest/v1/visitor_conversations?id=neq.00000000-0000-0000-0000-000000000000', { method: 'DELETE' });
  if (!delConv.ok) return { ok: false, status: 502, error: `Supabase ${delConv.status}` };
  return { ok: true, deleted: true };
}

function sendOpResult(res, result) {
  if (!result.ok) return res.status(result.status || 502).json({ ok: false, error: result.error });
  const { ok, status, ...rest } = result;
  return res.json({ ok: true, ...rest });
}

// ---------------------------------------------------------------------------
// Live presence + owner voice messages (مالك يتدخل بصوته الحقيقي)
// ---------------------------------------------------------------------------
// The visitor page sends a heartbeat every ~10s and polls every ~2s for
// voice messages مالك recorded in his secret admin page («مباشر الآن»).
// When one arrives it plays immediately in the visitor's chat, taking the
// AI's place for that moment, then the AI continues as before. This is
// record-then-send, not live streaming. It needs the direct Postgres
// connection (DATABASE_URL); without it every endpoint below fails
// gracefully and the chat behaves exactly as before. New tables are
// created at runtime (CREATE TABLE IF NOT EXISTS) so مالك needs no SQL.
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const OWNER_AUDIO_MAX_BYTES = 1.5 * 1024 * 1024;
const OWNER_AUDIO_MIME_RE = /^audio\/(webm|ogg|mp4|mpeg|wav|x-m4a|aac)(;.*)?$/i;

let liveTablesReady = null;
function ensureLiveTables() {
  if (!process.env.DATABASE_URL) return Promise.resolve(false);
  if (!liveTablesReady) {
    liveTablesReady = (async () => {
      const pool = getPgPool();
      await pool.query(`CREATE TABLE IF NOT EXISTS public.visitor_presence (
        conversation_id uuid PRIMARY KEY,
        visitor_name text,
        mode text NOT NULL DEFAULT 'text',
        last_seen timestamptz NOT NULL DEFAULT now(),
        created_at timestamptz NOT NULL DEFAULT now()
      )`);
      await pool.query(`CREATE TABLE IF NOT EXISTS public.owner_voice_messages (
        id uuid PRIMARY KEY,
        conversation_id uuid NOT NULL,
        mime_type text NOT NULL,
        audio_base64 text NOT NULL,
        created_at timestamptz NOT NULL DEFAULT now(),
        delivered_at timestamptz
      )`);
      await pool.query(`CREATE INDEX IF NOT EXISTS owner_voice_messages_pending_idx
        ON public.owner_voice_messages (conversation_id, created_at)
        WHERE delivered_at IS NULL`);
      return true;
    })().catch((e) => {
      liveTablesReady = null; // let a later request retry
      throw e;
    });
  }
  return liveTablesReady;
}

// Tiny per-key rate limiter (best-effort per server instance, like the
// login and voice limiters above).
const liveHits = new Map();
function liveRateLimited(key, maxPerMinute) {
  const now = Date.now();
  const hits = (liveHits.get(key) || []).filter((t) => now - t < 60_000);
  if (hits.length >= maxPerMinute) { liveHits.set(key, hits); return true; }
  hits.push(now);
  liveHits.set(key, hits);
  return false;
}

async function recordPresence(conversationId, visitorName, mode) {
  if (!process.env.DATABASE_URL) return { ok: true, saved: false, reason: 'database_not_configured' };
  try {
    await ensureLiveTables();
    await getPgPool().query(
      `INSERT INTO public.visitor_presence (conversation_id, visitor_name, mode, last_seen)
       VALUES ($1, $2, $3, now())
       ON CONFLICT (conversation_id) DO UPDATE
         SET visitor_name = COALESCE(EXCLUDED.visitor_name, public.visitor_presence.visitor_name),
             mode = EXCLUDED.mode, last_seen = now()`,
      [conversationId, visitorName || null, mode === 'voice' ? 'voice' : 'text']
    );
    return { ok: true, saved: true };
  } catch (e) {
    return { ok: true, saved: false, reason: 'pg_error' };
  }
}

async function listLiveVisitors() {
  if (!process.env.DATABASE_URL) return { ok: false, status: 503, error: 'database_not_configured' };
  try {
    await ensureLiveTables();
    // Opportunistic cleanup so these tables stay tiny on the free tier:
    // stale presence (>1 hour), undelivered clips older than a day (the
    // visitor never came back), and delivered markers older than a week.
    await getPgPool().query("DELETE FROM public.visitor_presence WHERE last_seen < now() - interval '1 hour'");
    await getPgPool().query("DELETE FROM public.owner_voice_messages WHERE delivered_at IS NULL AND created_at < now() - interval '1 day'");
    await getPgPool().query("DELETE FROM public.owner_voice_messages WHERE delivered_at IS NOT NULL AND delivered_at < now() - interval '7 days'");
    const r = await getPgPool().query(
      `SELECT p.conversation_id, p.visitor_name, p.mode, p.last_seen,
              (SELECT count(*)::int FROM public.visitor_messages m WHERE m.conversation_id = p.conversation_id) AS message_count,
              (SELECT m.content FROM public.visitor_messages m WHERE m.conversation_id = p.conversation_id ORDER BY m.created_at DESC LIMIT 1) AS last_message
         FROM public.visitor_presence p
        WHERE p.last_seen > now() - interval '30 seconds'
        ORDER BY p.last_seen DESC
        LIMIT 50`
    );
    return { ok: true, visitors: r.rows };
  } catch (e) {
    return { ok: false, status: 502, error: 'pg_error' };
  }
}

async function listConversationMessages(conversationId) {
  if (!process.env.DATABASE_URL) return { ok: false, status: 503, error: 'database_not_configured' };
  try {
    await ensureLiveTables();
    const r = await getPgPool().query(
      `SELECT id, role, content, created_at FROM public.visitor_messages
        WHERE conversation_id = $1 ORDER BY created_at ASC LIMIT 200`,
      [conversationId]
    );
    return { ok: true, messages: r.rows };
  } catch (e) {
    return { ok: false, status: 502, error: 'pg_error' };
  }
}

async function saveOwnerVoiceMessage(conversationId, mimeType, audioBase64) {
  if (!process.env.DATABASE_URL) return { ok: false, status: 503, error: 'database_not_configured' };
  try {
    await ensureLiveTables();
    const pool = getPgPool();
    // Make sure the conversation row exists so the placeholder message
    // below can attach to it even if the visitor has not chatted yet.
    await pool.query(
      'INSERT INTO public.visitor_conversations (id, visitor_name) VALUES ($1, NULL) ON CONFLICT (id) DO NOTHING',
      [conversationId]
    );
    const id = randomUUID();
    await pool.query(
      'INSERT INTO public.owner_voice_messages (id, conversation_id, mime_type, audio_base64) VALUES ($1, $2, $3, $4)',
      [id, conversationId, mimeType, audioBase64]
    );
    // A neutral placeholder in the saved history (visible only in مالك's
    // dashboard), so he can see where his voice message landed. The
    // visitor sees no label at all — just a normal assistant voice reply.
    await pool.query(
      "INSERT INTO public.visitor_messages (conversation_id, role, content) VALUES ($1, 'assistant', '🎙️ رد صوتي')",
      [conversationId]
    );
    return { ok: true, id };
  } catch (e) {
    return { ok: false, status: 502, error: 'pg_error' };
  }
}

async function claimOwnerVoiceMessages(conversationId) {
  if (!process.env.DATABASE_URL) return { ok: true, messages: [] };
  try {
    await ensureLiveTables();
    // Claim atomically: each clip is handed to the visitor page once, and
    // the stored audio is wiped in the same step so clips never pile up
    // in storage — only a small delivered-marker row remains.
    const r = await getPgPool().query(
      `WITH pending AS (
         SELECT id, mime_type, audio_base64, created_at
           FROM public.owner_voice_messages
          WHERE conversation_id = $1 AND delivered_at IS NULL
          ORDER BY created_at ASC LIMIT 5
          FOR UPDATE SKIP LOCKED
       ), cleared AS (
         UPDATE public.owner_voice_messages o
            SET delivered_at = now(), audio_base64 = ''
           FROM pending p WHERE o.id = p.id
         RETURNING o.id
       )
       SELECT p.id, p.mime_type, p.audio_base64, p.created_at
         FROM pending p JOIN cleared c ON c.id = p.id
        ORDER BY p.created_at ASC`,
      [conversationId]
    );
    const messages = (r.rows || [])
      .map((m) => ({ id: m.id, mimeType: m.mime_type, audioBase64: m.audio_base64, createdAt: m.created_at }));
    return { ok: true, messages };
  } catch (e) {
    return { ok: true, messages: [] };
  }
}

async function listSentVoiceMessages(conversationId) {
  if (!process.env.DATABASE_URL) return { ok: false, status: 503, error: 'database_not_configured' };
  try {
    await ensureLiveTables();
    const r = await getPgPool().query(
      `SELECT id, mime_type, created_at, delivered_at,
              (audio_base64 <> '') AS has_audio,
              length(audio_base64) AS audio_chars
         FROM public.owner_voice_messages
        WHERE conversation_id = $1
        ORDER BY created_at DESC LIMIT 20`,
      [conversationId]
    );
    return { ok: true, voiceMessages: r.rows };
  } catch (e) {
    return { ok: false, status: 502, error: 'pg_error' };
  }
}

async function deleteSentVoiceMessage(id) {
  if (!process.env.DATABASE_URL) return { ok: false, status: 503, error: 'database_not_configured' };
  try {
    await ensureLiveTables();
    await getPgPool().query('DELETE FROM public.owner_voice_messages WHERE id = $1', [id]);
    return { ok: true, deleted: true };
  } catch (e) {
    return { ok: false, status: 502, error: 'pg_error' };
  }
}

// POST /api/presence { conversationId, visitorName?, mode? }
// Lightweight heartbeat from the visitor page. Never fails the chat.
app.post('/api/presence', async (req, res) => {
  const body = req.body || {};
  const conversationId = String(body.conversationId || '');
  if (!UUID_RE.test(conversationId)) return res.status(400).json({ ok: false, error: 'invalid_conversation' });
  if (liveRateLimited('presence:' + clientIp(req), 60)) return res.status(429).json({ ok: false, error: 'rate_limited' });
  const result = await recordPresence(
    conversationId,
    body.visitorName ? String(body.visitorName).slice(0, 80) : null,
    body.mode
  );
  res.json(result);
});

// GET /api/owner-messages?conversationId=<uuid>
// The visitor page polls this; only that exact conversation's clips are
// returned, and each clip is delivered once.
app.get('/api/owner-messages', async (req, res) => {
  const conversationId = String((req.query && req.query.conversationId) || '');
  if (!UUID_RE.test(conversationId)) return res.status(400).json({ ok: false, error: 'invalid_conversation' });
  if (liveRateLimited('poll:' + clientIp(req), 120)) return res.status(429).json({ ok: false, error: 'rate_limited' });
  res.json(await claimOwnerVoiceMessages(conversationId));
});

// GET /api/forwarded?token=ADMIN_TOKEN
// قائمة الأسئلة الموصَّلة إلى مالك بحالة new، ليقرأها مالك في تطبيق Muse.
// محمية برمز ADMIN_TOKEN (متغير بيئة في Vercel)، ولا تعرض أي مفتاح.
// POST /api/forwarded/:id/read?token=... — تعليم السؤال كمقروء.
// GET /api/recent?token=ADMIN_TOKEN — أحدث محادثات الزوار مع رسائلها.
// DELETE /api/recent/:id?token=... — حذف محادثة واحدة ورسائلها.
// POST /api/recent/delete-all?token=... — حذف كل المحادثات المحفوظة.
function hasAdminToken(req) {
  const token = req.query && req.query.token;
  return Boolean(process.env.ADMIN_TOKEN) && token === process.env.ADMIN_TOKEN;
}
function requireAdminToken(req, res, next) {
  if (!hasAdminToken(req)) return res.status(403).json({ ok: false, error: 'غير مصرّح.' });
  next();
}

app.get('/api/forwarded', requireAdminToken, async (req, res) => {
  sendOpResult(res, await listForwardedQuestions());
});

app.post('/api/forwarded/:id/read', requireAdminToken, async (req, res) => {
  sendOpResult(res, await markForwardedRead(req.params.id));
});

app.get('/api/recent', requireAdminToken, async (req, res) => {
  sendOpResult(res, await listRecentConversations(req.query.limit));
});

app.delete('/api/recent/:id', requireAdminToken, async (req, res) => {
  sendOpResult(res, await deleteConversationById(req.params.id));
});

app.post('/api/recent/delete-all', requireAdminToken, async (req, res) => {
  sendOpResult(res, await deleteAllConversations());
});

// ---------------------------------------------------------------------------
// Secret admin page (owner login)
// ---------------------------------------------------------------------------
// When ADMIN_PATH (a secret word only مالك knows), ADMIN_USERNAME and
// ADMIN_PASSWORD are set in Vercel, the admin page lives at /<ADMIN_PATH>
// and nowhere else: it is not linked from the site, /admin does not exist,
// and visitors cannot even attempt to log in. Login attempts are limited
// and the session is a signed httpOnly cookie scoped to the secret path.
// The page file (admin.html) sits outside public/ so static serving never
// exposes it at a guessable address.
const ADMIN_PATH = (process.env.ADMIN_PATH || '').trim();
const adminEnabled = /^[A-Za-z0-9_-]{6,64}$/.test(ADMIN_PATH)
  && Boolean(process.env.ADMIN_USERNAME)
  && Boolean(process.env.ADMIN_PASSWORD);

function sha256Hex(s) {
  return createHash('sha256').update(String(s)).digest('hex');
}
function safeEqual(a, b) {
  return timingSafeEqual(Buffer.from(sha256Hex(a)), Buffer.from(sha256Hex(b)));
}
function sessionKey() {
  return sha256Hex('mkk-admin-session:' + process.env.ADMIN_PASSWORD);
}
function makeSessionValue() {
  const exp = String(Date.now() + 7 * 24 * 60 * 60 * 1000);
  const sig = createHmac('sha256', sessionKey()).update(exp).digest('hex');
  return `${exp}.${sig}`;
}
function hasValidSession(req) {
  const cookie = (req.headers && req.headers.cookie) || '';
  const m = cookie.match(/(?:^|;\s*)mkk_admin=([^;]+)/);
  if (!m) return false;
  const parts = decodeURIComponent(m[1]).split('.');
  if (parts.length !== 2) return false;
  const exp = Number(parts[0]);
  if (!Number.isFinite(exp) || exp < Date.now()) return false;
  const expected = createHmac('sha256', sessionKey()).update(parts[0]).digest('hex');
  return safeEqual(parts[1], expected);
}
function clientIp(req) {
  const fwd = (req.headers && req.headers['x-forwarded-for']) || '';
  return String(fwd).split(',')[0].trim() || (req.socket && req.socket.remoteAddress) || 'unknown';
}

// Best-effort login throttling (per server instance): 5 failures lock the
// address out for 15 minutes. Combined with the secret path and a strong
// password, guessing is impractical.
const loginAttempts = new Map();
function loginLocked(ip) {
  const rec = loginAttempts.get(ip);
  return Boolean(rec && rec.lockedUntil && rec.lockedUntil > Date.now());
}
function noteLoginFail(ip) {
  const rec = loginAttempts.get(ip) || { fails: 0, lockedUntil: 0 };
  rec.fails += 1;
  if (rec.fails >= 5) {
    rec.lockedUntil = Date.now() + 15 * 60 * 1000;
    rec.fails = 0;
  }
  loginAttempts.set(ip, rec);
}

if (adminEnabled) {
  const base = '/' + ADMIN_PATH;
  const requireSession = (req, res, next) => {
    if (!hasValidSession(req)) return res.status(401).json({ ok: false, error: 'غير مسجّل الدخول.' });
    next();
  };

  app.get([base, base + '/'], (req, res) => res.sendFile(path.join(__dirname, 'admin.html')));

  app.get(base + '/api/me', (req, res) => {
    res.json({ ok: true, loggedIn: hasValidSession(req) });
  });

  app.post(base + '/login', async (req, res) => {
    const ip = clientIp(req);
    if (loginLocked(ip)) {
      return res.status(429).json({ ok: false, error: 'محاولات كثيرة. انتظر قليلاً ثم حاول مجدداً.' });
    }
    const username = (req.body && req.body.username) || '';
    const password = (req.body && req.body.password) || '';
    const okUser = safeEqual(username, process.env.ADMIN_USERNAME);
    const okPass = safeEqual(password, process.env.ADMIN_PASSWORD);
    if (!okUser || !okPass) {
      noteLoginFail(ip);
      await new Promise((r) => setTimeout(r, 600));
      return res.status(401).json({ ok: false, error: 'اسم المستخدم أو كلمة السر غير صحيحة.' });
    }
    loginAttempts.delete(ip);
    res.setHeader('Set-Cookie', `mkk_admin=${makeSessionValue()}; HttpOnly; Secure; SameSite=Lax; Path=${base}; Max-Age=${7 * 24 * 60 * 60}`);
    res.json({ ok: true });
  });

  app.post(base + '/logout', (req, res) => {
    res.setHeader('Set-Cookie', `mkk_admin=; HttpOnly; Secure; SameSite=Lax; Path=${base}; Max-Age=0`);
    res.json({ ok: true });
  });

  app.get(base + '/api/recent', requireSession, async (req, res) => {
    sendOpResult(res, await listRecentConversations(req.query.limit));
  });

  app.delete(base + '/api/recent/:id', requireSession, async (req, res) => {
    sendOpResult(res, await deleteConversationById(req.params.id));
  });

  app.post(base + '/api/recent/delete-all', requireSession, async (req, res) => {
    sendOpResult(res, await deleteAllConversations());
  });

  app.get(base + '/api/forwarded', requireSession, async (req, res) => {
    sendOpResult(res, await listForwardedQuestions());
  });

  app.post(base + '/api/forwarded/:id/read', requireSession, async (req, res) => {
    sendOpResult(res, await markForwardedRead(req.params.id));
  });

  // «مباشر الآن»: who is in the chat right now, their messages live, and
  // sending مالك's recorded voice message into a chosen conversation.
  app.get(base + '/api/live', requireSession, async (req, res) => {
    sendOpResult(res, await listLiveVisitors());
  });

  app.get(base + '/api/live/:id/messages', requireSession, async (req, res) => {
    if (!UUID_RE.test(req.params.id)) return res.status(400).json({ ok: false, error: 'invalid_conversation' });
    sendOpResult(res, await listConversationMessages(req.params.id));
  });

  const bigJsonParser = express.json({ limit: '2.5mb' });
  app.post(
    base + '/api/live/:id/live-voice',
    requireSession,
    (req, res, next) => bigJsonParser(req, res, (err) => {
      if (err) return res.status(413).json({ ok: false, error: 'audio_too_large' });
      next();
    }),
    async (req, res) => {
      if (!UUID_RE.test(req.params.id)) return res.status(400).json({ ok: false, error: 'invalid_conversation' });
      if (liveRateLimited('owner-voice:' + clientIp(req), 20)) {
        return res.status(429).json({ ok: false, error: 'rate_limited' });
      }
      const mimeType = String((req.body && req.body.mimeType) || '');
      const audioBase64 = String((req.body && req.body.audioBase64) || '');
      if (!OWNER_AUDIO_MIME_RE.test(mimeType)) {
        return res.status(400).json({ ok: false, error: 'invalid_audio_type' });
      }
      if (!audioBase64 || !/^[A-Za-z0-9+/=]+$/.test(audioBase64)) {
        return res.status(400).json({ ok: false, error: 'invalid_audio' });
      }
      const approxBytes = Math.floor((audioBase64.length * 3) / 4);
      if (approxBytes > OWNER_AUDIO_MAX_BYTES) {
        return res.status(413).json({ ok: false, error: 'audio_too_large' });
      }
      sendOpResult(res, await saveOwnerVoiceMessage(req.params.id, mimeType, audioBase64));
    }
  );

  // Sent voice messages for a conversation + manual «مسح» (delete), so
  // مالك can remove a clip himself; delivered clips already have their
  // audio wiped automatically and only a small marker row remains.
  app.get(base + '/api/live/:id/voice-messages', requireSession, async (req, res) => {
    if (!UUID_RE.test(req.params.id)) return res.status(400).json({ ok: false, error: 'invalid_conversation' });
    sendOpResult(res, await listSentVoiceMessages(req.params.id));
  });

  app.delete(base + '/api/live/voice-messages/:msgId', requireSession, async (req, res) => {
    if (!UUID_RE.test(req.params.msgId)) return res.status(400).json({ ok: false, error: 'invalid_message' });
    sendOpResult(res, await deleteSentVoiceMessage(req.params.msgId));
  });
}

// POST /api/visits  { conversationId?, visitorName?, messages: [{role, content}] }
// Explicit save endpoint used by the client as well. Never fails the chat.
app.post('/api/visits', async (req, res) => {
  const body = req.body || {};
  let conversationId = body.conversationId || null;
  if (!conversationId) {
    const created = await ensureConversation(body.visitorName);
    conversationId = created.id;
    if (!created.id) return res.json({ ok: true, saved: false, reason: created.reason, conversationId: null });
  } else {
    // Client-generated id (the chat answers before saving now): make sure
    // the conversation row exists before attaching messages to it.
    const created = await ensureConversation(body.visitorName, conversationId);
    if (!created.id) return res.json({ ok: true, saved: false, reason: created.reason, conversationId });
  }
  const saved = await saveMessages(conversationId, body.messages);
  res.json({ ok: true, saved: saved.saved, reason: saved.saved ? null : saved.reason, conversationId });
});

// POST /api/voice  { text }  -> audio/mpeg (ElevenLabs, server-side only)
// Simple per-IP rate limit so one visitor cannot drain the ElevenLabs credits.
const voiceHits = new Map();
app.post('/api/voice', async (req, res) => {
  const text = String((req.body && req.body.text) || '').trim().slice(0, 1000);
  if (!text) return res.status(400).json({ ok: false, error: 'لا يوجد نص للنطق.' });

  const apiKey = process.env.ELEVENLABS_API_KEY;
  const voiceId = process.env.ELEVENLABS_VOICE_ID;
  if (!apiKey || !voiceId) {
    return res.status(503).json({ ok: false, error: 'الصوت المستنسخ غير مفعّل على الخادم بعد. أدخل ELEVENLABS_API_KEY و ELEVENLABS_VOICE_ID في متغيرات البيئة.' });
  }

  const ip = req.ip || req.socket.remoteAddress || 'unknown';
  const now = Date.now();
  const hits = (voiceHits.get(ip) || []).filter((t) => now - t < 60_000);
  if (hits.length >= 10) return res.status(429).json({ ok: false, error: 'طلبات صوتية كثيرة جداً. انتظر دقيقة ثم جرّب مجدداً.' });
  hits.push(now);
  voiceHits.set(ip, hits);

  try {
    const model = process.env.ELEVENLABS_MODEL_ID || 'eleven_multilingual_v2';
    const r = await fetch(`https://api.elevenlabs.io/v1/text-to-speech/${encodeURIComponent(voiceId)}?output_format=mp3_44100_128`, {
      method: 'POST',
      headers: { 'xi-api-key': apiKey, 'Content-Type': 'application/json', Accept: 'audio/mpeg' },
      body: JSON.stringify({ text, model_id: model, voice_settings: { stability: 0.5, similarity_boost: 0.75 } }),
    });
    if (!r.ok) {
      const body = await r.text();
      return res.status(502).json({ ok: false, error: `ردّت ElevenLabs بحالة ${r.status}.`, detail: body.slice(0, 300) });
    }
    const buf = Buffer.from(await r.arrayBuffer());
    res.setHeader('Content-Type', 'audio/mpeg');
    res.setHeader('Content-Length', buf.length);
    res.send(buf);
  } catch (e) {
    res.status(502).json({ ok: false, error: 'تعذّر الوصول إلى ElevenLabs. تحقق من اتصال الشبكة.' });
  }
});

app.get('/', (req, res) => res.sendFile(path.join(__dirname, 'public', 'index.html')));

if (require.main === module) {
  app.listen(PORT, () => {
    console.log(`mkk Ai server running on http://localhost:${PORT}`);
    console.log(`Supabase configured: ${Boolean(process.env.SUPABASE_URL && process.env.SUPABASE_ANON_KEY)}`);
    console.log(`Supabase saving (service role) configured: ${Boolean(process.env.SUPABASE_SERVICE_ROLE_KEY)}`);
    console.log(`ElevenLabs configured: ${Boolean(process.env.ELEVENLABS_API_KEY && process.env.ELEVENLABS_VOICE_ID)}`);
  });
}

module.exports = app;
