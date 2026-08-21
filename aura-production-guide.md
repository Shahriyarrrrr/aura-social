# AURA — taking it from artifact to production

The single file you can run today is the whole product surface. This is the path to a real
multi-user app, with the stack choice justified and the parts that are easy to get wrong
written out.

---

## Stack

| Layer | Pick | Why this one |
|---|---|---|
| App | **Next.js 15 (App Router) + TypeScript** | Server Components keep the feed query on the server, so you ship less JS. Route Handlers give you an API without a second service. |
| Data + auth + realtime + files | **Supabase** (Postgres, RLS, Realtime, Storage) | Row-Level Security means authorization lives in the database, not in code you might forget to write. Realtime covers chat without running your own socket server. |
| Media | **Supabase Storage** + `sharp` on upload | Signed URLs, per-user prefixes, transform on write instead of on every read. |
| State | **TanStack Query** | Optimistic likes and comments with automatic rollback — the artifact does this by hand. |
| Styling | **Tailwind + CSS variables** | The theme engine already works this way; nothing changes. |
| Video | **Mux** or **Cloudflare Stream** when reels get real traffic | Direct-to-storage webm does not survive a real audience. |

React Native (Expo) is the eventual answer for the camera. `expo-camera` and
`expo-av` give you the native capture pipeline that `getUserMedia` can only approximate,
and the same Supabase client works there.

---

## Schema

```sql
-- profiles mirror auth.users; never expose auth.users to the client
create table profiles (
  id uuid primary key references auth.users on delete cascade,
  handle text unique not null check (handle ~ '^[a-z0-9._]{3,24}$'),
  name text not null default '',
  bio text not null default '' check (char_length(bio) <= 160),
  avatar_url text,
  is_private boolean not null default false,
  created_at timestamptz not null default now()
);

create table posts (
  id uuid primary key default gen_random_uuid(),
  author uuid not null references profiles on delete cascade,
  media_path text not null,
  kind text not null check (kind in ('photo','video')),
  tint text,
  caption text not null default '' check (char_length(caption) <= 2200),
  alt text default '',
  place text default '',
  created_at timestamptz not null default now()
);
create index posts_author_created on posts (author, created_at desc);

create table follows (
  follower uuid not null references profiles on delete cascade,
  followee uuid not null references profiles on delete cascade,
  state text not null default 'accepted' check (state in ('pending','accepted')),
  primary key (follower, followee),
  check (follower <> followee)
);

create table likes (
  post uuid not null references posts on delete cascade,
  actor uuid not null references profiles on delete cascade,
  primary key (post, actor)
);

create table comments (
  id uuid primary key default gen_random_uuid(),
  post uuid not null references posts on delete cascade,
  author uuid not null references profiles on delete cascade,
  body text not null check (char_length(body) between 1 and 500),
  created_at timestamptz not null default now()
);

create table blocks (
  blocker uuid not null references profiles on delete cascade,
  blocked uuid not null references profiles on delete cascade,
  primary key (blocker, blocked)
);

-- chat: server stores ciphertext only (see "Messages" below)
create table threads (id uuid primary key default gen_random_uuid(),
  created_at timestamptz not null default now());
create table thread_members (
  thread uuid not null references threads on delete cascade,
  member uuid not null references profiles on delete cascade,
  primary key (thread, member)
);
create table messages (
  id uuid primary key default gen_random_uuid(),
  thread uuid not null references threads on delete cascade,
  sender uuid not null references profiles on delete cascade,
  ciphertext text not null,   -- base64 AES-GCM
  iv text not null,
  created_at timestamptz not null default now()
);
create index messages_thread_created on messages (thread, created_at desc);
```

## Row-Level Security

Turn it on everywhere first — an un-RLS'd table with an anon key is a public table.

```sql
alter table profiles, posts, likes, comments, follows, blocks,
             threads, thread_members, messages enable row level security;

-- a post is visible if it's yours, its author is public, or you're an accepted follower
create policy read_posts on posts for select using (
  author = auth.uid()
  or exists (select 1 from profiles p where p.id = posts.author and not p.is_private)
  or exists (select 1 from follows f
             where f.followee = posts.author and f.follower = auth.uid()
               and f.state = 'accepted')
);

-- and never if either side blocked the other
create policy no_blocked on posts as restrictive for select using (
  not exists (select 1 from blocks b
              where (b.blocker = auth.uid() and b.blocked = posts.author)
                 or (b.blocker = posts.author and b.blocked = auth.uid()))
);

create policy write_own_posts on posts for insert with check (author = auth.uid());
create policy edit_own_posts  on posts for update using (author = auth.uid());
create policy drop_own_posts  on posts for delete using (author = auth.uid());

create policy read_thread on messages for select using (
  exists (select 1 from thread_members m
          where m.thread = messages.thread and m.member = auth.uid())
);
create policy send_message on messages for insert with check (
  sender = auth.uid()
  and exists (select 1 from thread_members m
              where m.thread = messages.thread and m.member = auth.uid())
);
```

Storage: bucket `media`, private, path `{user_id}/{post_id}.jpg`, with a policy that the
first path segment must equal `auth.uid()`. Serve through signed URLs with a short TTL.

---

## What changes from the artifact, and what doesn't

**Passwords move to Supabase Auth.** Drop the PBKDF2 code — argon2id on their side is
better than anything running in a browser tab, and it survives a stolen laptop. Keep the
strength meter, the lockout copy, and the sign-in log UI; they're product, not crypto.

**Messages keep their encryption, and it gets stronger.** The schema above stores
ciphertext because that's the whole point: generate an ECDH P-256 keypair per device via
`crypto.subtle.generateKey`, publish the public key on the profile, derive a shared secret
per thread, encrypt with AES-GCM before insert. The server holds bytes it cannot read.
The `seal` / `unseal` functions in the artifact port over unchanged — only the key
derivation changes.

**Everything else ports directly**: the theme engine, the aurora canvas, the camera
pipeline (canvas + `ctx.filter` + `MediaRecorder`), the tint extraction, the command
palette, the focus-trapped sheets, the sanitizer.

---

## Security checklist before you ship

- [ ] RLS on every table, verified by querying with the anon key and expecting zero rows
- [ ] Service-role key only in server code — never `NEXT_PUBLIC_`
- [ ] Rate limit auth and write routes (Upstash Redis, keyed by IP + user)
- [ ] CSP header, no `unsafe-inline`; `frame-ancestors 'none'`
- [ ] Signed, short-lived media URLs; strip EXIF (including GPS) on upload
- [ ] Validate every payload server-side with Zod — the client sanitizer is convenience, not defense
- [ ] Report queue with a human in the loop; hash-match known-bad media before it goes public
- [ ] Soft-delete with a 30-day window, plus a real "download your data" export
- [ ] Audit log for sign-ins, password changes, and blocks
- [ ] `npm audit` and Dependabot in CI

---

## Order of work

1. Supabase project, schema, RLS. Prove the policies with a test user before writing UI.
2. Next.js shell + Auth. Port the profile, feed, and post components as-is.
3. Uploads: client compress (already written) → signed upload → row insert.
4. Realtime chat with the ECDH layer.
5. Reels on a real video pipeline.
6. Expo app sharing the `lib/` folder.
