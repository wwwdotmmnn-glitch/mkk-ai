-- mkk Ai — جداول محادثات الزوار في Supabase
-- ---------------------------------------------------------------
-- نفّذ هذا الملف في Supabase: SQL Editor → New query → الصق الملف → Run
-- المشروع: izwtutdmwcpilugjtmkz
--
-- مهم: هذه الجداول تُكتب من الخادم فقط (server.js) باستخدام مفتاح
-- service_role. لا يوجد أي Policy يسمح للكتابة العامة (anon) من
-- المتصفح، فزائر لا يستطيع إدخال صفوف بنفسه مباشرة في قاعدة البيانات.
-- القراءة العامة ممنوعة أيضاً؛ مالك يرى المحادثات من لوحة تحكم
-- Supabase (Table Editor) أو من لوحة تحكم mkk Ai بعد ربطها.

create table if not exists public.visitor_conversations (
  id uuid primary key default gen_random_uuid(),
  visitor_name text,
  created_at timestamptz not null default now()
);

create table if not exists public.visitor_messages (
  id bigint generated always as identity primary key,
  conversation_id uuid not null references public.visitor_conversations (id) on delete cascade,
  role text not null check (role in ('user', 'assistant')),
  content text not null,
  created_at timestamptz not null default now()
);

create index if not exists visitor_messages_conversation_idx
  on public.visitor_messages (conversation_id, created_at);

-- أسئلة موصَّلة إلى مالك: سؤال شخصي عن مالك وافق الزائر على توصيله،
-- فيراه مالك مباشرة في Table Editor كرسالة جديدة.
create table if not exists public.forwarded_questions (
  id uuid primary key default gen_random_uuid(),
  conversation_id uuid references public.visitor_conversations (id) on delete set null,
  visitor_name text,
  question text not null,
  status text not null default 'new' check (status in ('new', 'read', 'answered')),
  created_at timestamptz not null default now()
);

-- تفعيل RLS على الجداول
alter table public.visitor_conversations enable row level security;
alter table public.visitor_messages enable row level security;
alter table public.forwarded_questions enable row level security;

-- لا Policy عامة للكتابة: دور anon (المفتاح العام) لا يستطيع
-- INSERT ولا SELECT ولا UPDATE ولا DELETE في أي من الجدولين.
-- الكتابة والقراءة من الخادم فقط عبر service_role، الذي يتجاوز RLS
-- تلقائياً ولا يحتاج Policy.
-- (إن أردت أن يقرأ مالك الجداول من Table Editor فهو يفعل ذلك بدور
-- postgres / service_role من لوحة Supabase نفسها، لا عبر anon.)

-- ملاحظة: إن جرّبت الحفظ بمفتاح anon فقط فستفشل الكتابة برسالة
-- RLS، وهذا متعمّد. أدخل SUPABASE_SERVICE_ROLE_KEY في متغيرات
-- بيئة Vercel (Settings → Environment Variables) ليحفظ الخادم
-- محادثات الزوار. لا تضع مفتاح service_role في الكود أو في GitHub أبداً.
