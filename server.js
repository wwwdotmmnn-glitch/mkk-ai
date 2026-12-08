// mkk Ai — server version for visitors
// ---------------------------------------
// Express server that serves the Arabic RTL chat page and exposes only
// server-side API routes. The browser never talks to ElevenLabs or
// Supabase directly, so no API key is ever sent to a visitor.
//
// Env vars (see .env.example — never put real keys in code):
//   SUPABASE_URL, SUPABASE_ANON_KEY, SUPABASE_SERVICE_ROLE_KEY (optional,
//     required for saving visitor chats — see supabase.sql / README.md)
//   ELEVENLABS_API_KEY, ELEVENLABS_VOICE_ID, ELEVENLABS_MODEL_ID
//   OPENAI_API_KEY (optional — generative replies; without it the server
//     answers with preset answers + a clear fallback message)
//   PORT (default 3000)

const express = require('express');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;

app.use(express.json({ limit: '200kb' }));
app.use(express.static(path.join(__dirname, 'public')));

// ---------------------------------------------------------------------------
// Identity / preset answers (same as in the private mkk Ai app)
// ---------------------------------------------------------------------------
const IDENTITY_ANSWER = 'أنا مساعد ذكاء اصطناعي تم تصميمي من قبل مالك الخياط (malek alkhyat).';

const PRESETS = [
  {
    keys: ['من أنت', 'من انت', 'من صممك', 'من صنعك', 'من أنشأك', 'من انشأك', 'من الذي صممك', 'من الذي صنعك', 'عرف بنفسك', 'عرّف بنفسك', 'ما اسمك', 'من هو مالك الخياط', 'من مالك الخياط'],
    answer: IDENTITY_ANSWER,
  },
  {
    keys: ['ماذا تستطيع أن تفعل', 'ماذا تستطيع ان تفعل', 'ما الذي تستطيع فعله', 'ماذا يمكنك أن تفعل', 'ماذا يمكنك ان تفعل', 'ما هي قدراتك', 'ما هي خدماتك'],
    answer: 'أنا mkk Ai، مساعد ذكاء اصطناعي صممه مالك الخياط (malek alkhyat). أستطيع الإجابة عن الأسئلة، والشرح ببساطة، والكتابة والترجمة والأفكار، والدردشة معك بالعربية، ويمكنك أيضاً الضغط على زر «مكالمة صوتية» للتحدث معي صوتياً.',
  },
  {
    keys: ['مرحبا', 'مرحباً', 'السلام عليكم', 'هلا', 'اهلا', 'أهلا', 'صباح الخير', 'مساء الخير'],
    answer: 'أهلاً بك في mkk Ai! أنا مساعد ذكاء اصطناعي صممه مالك الخياط (malek alkhyat). كيف أستطيع مساعدتك اليوم؟',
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
      if (n === kn || n.startsWith(kn + ' ') || n.includes(kn)) return p.answer;
    }
  }
  return null;
}

// ---------------------------------------------------------------------------
// Supabase helpers (server-side only)
// ---------------------------------------------------------------------------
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
function supabaseHeaders(key) {
  return {
    apikey: key,
    Authorization: `Bearer ${key}`,
    'Content-Type': 'application/json',
    Prefer: 'return=representation',
  };
}

async function ensureConversation(visitorName) {
  const url = supabaseUrl();
  const key = supabaseWriteKey();
  if (!url || !key) return { id: null, saved: false, reason: 'supabase_not_configured' };
  try {
    const res = await fetch(`${url}/rest/v1/visitor_conversations`, {
      method: 'POST',
      headers: supabaseHeaders(key),
      body: JSON.stringify({ visitor_name: visitorName || null }),
    });
    if (!res.ok) {
      const body = await res.text();
      return { id: null, saved: false, reason: `supabase_${res.status}`, detail: body.slice(0, 300) };
    }
    const rows = await res.json();
    return { id: rows && rows[0] ? rows[0].id : null, saved: true };
  } catch (e) {
    return { id: null, saved: false, reason: 'supabase_unreachable', detail: String(e && e.message ? e.message : e).slice(0, 300) };
  }
}

async function saveMessages(conversationId, messages) {
  const url = supabaseUrl();
  const key = supabaseWriteKey();
  if (!url || !key) return { saved: false, reason: 'supabase_not_configured' };
  if (!conversationId || !Array.isArray(messages) || messages.length === 0) {
    return { saved: false, reason: 'no_messages' };
  }
  try {
    const rows = messages
      .filter((m) => m && m.content && String(m.content).trim())
      .map((m) => ({ conversation_id: conversationId, role: m.role === 'assistant' ? 'assistant' : 'user', content: String(m.content).slice(0, 4000) }));
    if (!rows.length) return { saved: false, reason: 'no_messages' };
    const res = await fetch(`${url}/rest/v1/visitor_messages`, {
      method: 'POST',
      headers: supabaseHeaders(key),
      body: JSON.stringify(rows),
    });
    if (!res.ok) {
      const body = await res.text();
      return { saved: false, reason: `supabase_${res.status}`, detail: body.slice(0, 300) };
    }
    return { saved: true };
  } catch (e) {
    return { saved: false, reason: 'supabase_unreachable', detail: String(e && e.message ? e.message : e).slice(0, 300) };
  }
}

// ---------------------------------------------------------------------------
// Optional generative replies (only if OPENAI_API_KEY is set)
// ---------------------------------------------------------------------------
async function generativeReply(history, text) {
  const key = process.env.OPENAI_API_KEY;
  if (!key) return null;
  try {
    const res = await fetch('https://api.openai.com/v1/chat/completions', {
      method: 'POST',
      headers: { Authorization: `Bearer ${key}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        model: 'gpt-4o-mini',
        messages: [
          { role: 'system', content: 'أنت mkk Ai، مساعد ذكاء اصطناعي ودود وذكي، صممه مالك الخياط (malek alkhyat). رد دائماً بالعربية ما لم يكتب المستخدم بلغة أخرى. إذا سألك المستخدم من أنت، قل: أنا مساعد ذكاء اصطناعي تم تصميمي من قبل مالك الخياط (malek alkhyat). لا تدّعِ أنك إنسان.' },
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
  res.json({
    ok: true,
    app: 'mkk Ai',
    supabaseConfigured: Boolean(process.env.SUPABASE_URL && process.env.SUPABASE_ANON_KEY),
    supabaseSavingConfigured: Boolean(process.env.SUPABASE_URL && process.env.SUPABASE_SERVICE_ROLE_KEY),
    elevenLabsConfigured: Boolean(process.env.ELEVENLABS_API_KEY && process.env.ELEVENLABS_VOICE_ID),
    generativeReplies: Boolean(process.env.OPENAI_API_KEY),
  });
});

// POST /api/chat  { message, history?, conversationId?, visitorName? }
// Returns { reply, preset, conversationId, saved, savedReason }
app.post('/api/chat', async (req, res) => {
  const message = String((req.body && req.body.message) || '').trim();
  if (!message) return res.status(400).json({ ok: false, error: 'اكتب رسالتك أولاً.' });

  let reply = presetAnswer(message);
  let preset = Boolean(reply);
  if (!reply) {
    reply = await generativeReply(req.body && req.body.history, message);
    if (!reply) {
      reply = 'شكراً لسؤالك. أنا mkk Ai، مساعد ذكاء اصطناعي صممه مالك الخياط (malek alkhyat). في هذه النسخة العامة أجيب مباشرة عن الأسئلة الجاهزة، مثل: «من أنت؟» و«ماذا تستطيع أن تفعل؟» — جرّب أن تسألني أحدهما، أو اضغط على زر «مكالمة صوتية» للتحدث معي صوتياً.';
    }
  }

  // Save the exchange to Supabase (best effort — chat never fails because of it)
  let conversationId = (req.body && req.body.conversationId) || null;
  let saved = { saved: false, reason: 'supabase_not_configured' };
  if (process.env.SUPABASE_URL && supabaseWriteKey()) {
    if (!conversationId) {
      const created = await ensureConversation(req.body && req.body.visitorName);
      conversationId = created.id;
      if (!created.id) saved = created;
    }
    if (conversationId) {
      saved = await saveMessages(conversationId, [
        { role: 'user', content: message },
        { role: 'assistant', content: reply },
      ]);
    }
  }

  res.json({ ok: true, reply, preset, conversationId, saved: saved.saved, savedReason: saved.saved ? null : saved.reason });
});

// POST /api/visits  { conversationId?, visitorName?, messages: [{role, content}] }
// Explicit save endpoint used by the client as well. Never fails the chat.
app.post('/api/visits', async (req, res) => {
  const body = req.body || {};
  let conversationId = body.conversationId || null;
  if (!conversationId) {
    const created = await ensureConversation(body.visitorName);
    conversationId = created.id;
    if (!created.id) return res.json({ ok: true, saved: false, reason: created.reason, conversationId: null });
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
