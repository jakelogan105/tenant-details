-- ════════════════════════════════════════════════════════════════════
--  Drop-box lockdown — run once in the DROP-BOX project's SQL editor.
--  Safe to re-run.
--
--  The problem: the anon key is public (it ships in config.js), and the old
--  policies let anyone holding it list EVERY row — `select * from
--  sign_requests` returned every tenant's report, lease and signature, and
--  `intake_invites` exposed every live invite token. The long random token
--  only protected you if nobody asked for the whole table.
--
--  The fix: anon loses all direct table access. Tenant pages instead call
--  security-definer functions that take a token and touch only that row.
--  Without a token there is nothing to list.
--
--  The landlord app is unaffected: it talks to the drop-box with the
--  service_role key, which bypasses row level security.
-- ════════════════════════════════════════════════════════════════════

begin;

-- ── 1. Remove every existing policy that anon (or "public") could use on
--       the drop-box tables, whatever it was called.
do $$
declare p record;
begin
  for p in
    select schemaname, tablename, policyname
    from pg_policies
    where schemaname = 'public'
      and tablename in ('sign_requests', 'intake_invites', 'intake_submissions')
      and (roles && array['public', 'anon', 'authenticated']::name[])
  loop
    execute format('drop policy %I on %I.%I', p.policyname, p.schemaname, p.tablename);
  end loop;
end $$;

alter table public.sign_requests      enable row level security;
alter table public.intake_invites     enable row level security;
alter table public.intake_submissions enable row level security;

-- Belt and braces: even if a permissive policy sneaks back in later,
-- anon has no table privileges to use it with.
revoke all on public.sign_requests  from anon, authenticated;
revoke all on public.intake_invites from anon, authenticated;
revoke all on public.intake_submissions from anon, authenticated;

-- ── 2. Signing: read one request by its token.
--       Expired rows come back without their payload, so the page can say
--       "expired" without showing the document.
create or replace function public.get_sign_request(p_token text)
returns table (payload jsonb, signed boolean, signer_name text, expires_at timestamptz)
language sql
stable
security definer
set search_path = ''
as $$
  select case when r.expires_at is not null and r.expires_at < now() then null else r.payload end,
         r.signed, r.signer_name, r.expires_at
  from public.sign_requests r
  where p_token is not null
    and length(p_token) >= 16
    and r.token = p_token
  limit 1;
$$;

-- ── 3. Signing: sign one request by its token.
--       Only an unsigned, unexpired, signable row can be signed, and only
--       once. The tenant can no longer rewrite the document: their comments
--       are appended to payload.tenantComments server-side, and signed_at is
--       the server's clock. Returns true if the signature was recorded.
create or replace function public.sign_sign_request(
  p_token       text,
  p_signer_name text,
  p_signature   text,
  p_comments    jsonb default null
)
returns boolean
language plpgsql
volatile
security definer
set search_path = ''
as $$
declare n int;
begin
  if p_token is null or length(p_token) < 16 then return false; end if;
  if coalesce(btrim(p_signer_name), '') = '' or length(p_signer_name) > 200 then
    raise exception 'signer name is required (max 200 characters)';
  end if;
  if p_signature is null or p_signature not like 'data:image/%' or length(p_signature) > 3000000 then
    raise exception 'signature must be an image data URL under 3 MB';
  end if;
  if p_comments is not null and (jsonb_typeof(p_comments) <> 'array' or length(p_comments::text) > 20000000) then
    raise exception 'comments must be a JSON array under 20 MB';
  end if;

  update public.sign_requests r
     set signed      = true,
         signer_name = btrim(p_signer_name),
         signature   = p_signature,
         signed_at   = now(),
         payload     = case
           when p_comments is null or jsonb_array_length(p_comments) = 0 then r.payload
           else jsonb_set(coalesce(r.payload, '{}'::jsonb), '{tenantComments}',
                          coalesce(r.payload -> 'tenantComments', '[]'::jsonb) || p_comments)
         end
   where r.token = p_token
     and r.signed is not true
     and (r.expires_at is null or r.expires_at > now())
     and coalesce(r.payload ->> 'viewOnly', 'false') <> 'true'
     and coalesce(r.payload ->> 'kind', '') <> 'pdf';
  get diagnostics n = row_count;
  return n = 1;
end;
$$;

-- ── 4. Intake: is this invite token live? (used by the policies below)
create or replace function public.intake_token_ok(p_token text)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1 from public.intake_invites i
    where p_token is not null
      and length(p_token) >= 16
      and i.token = p_token
      and i.used_at is null
      and (i.expires_at is null or i.expires_at > now())
  );
$$;

-- ── 5. Intake: read one invite by its token (only what the form shows).
create or replace function public.get_intake_invite(p_token text)
returns table (unit_label text, expires_at timestamptz)
language sql
stable
security definer
set search_path = ''
as $$
  select i.unit_label, i.expires_at
  from public.intake_invites i
  where public.intake_token_ok(p_token)
    and i.token = p_token
  limit 1;
$$;

-- ── 6. Intake: submit the form for a live invite. Tenants get no direct
--       access to intake_submissions at all — no reading, editing or
--       deleting, even their own. Running as the function owner also means
--       any existing trigger on intake_submissions (e.g. one that marks a
--       one-shot invite as used) keeps working without anon privileges.
create or replace function public.submit_intake(p_token text, p_payload jsonb, p_files jsonb default '[]'::jsonb)
returns boolean
language plpgsql
volatile
security definer
set search_path = ''
as $$
begin
  if not public.intake_token_ok(p_token) then
    raise exception 'this invite link is no longer active' using errcode = 'P0001';
  end if;
  if p_payload is null or jsonb_typeof(p_payload) <> 'object' then
    raise exception 'payload must be a JSON object';
  end if;
  if p_files is not null and jsonb_typeof(p_files) <> 'array' then
    raise exception 'files must be a JSON array';
  end if;
  if length(p_payload::text) + length(coalesce(p_files, '[]'::jsonb)::text) > 1000000 then
    raise exception 'submission too large';
  end if;
  insert into public.intake_submissions (token, payload, files)
  values (p_token, p_payload, coalesce(p_files, '[]'::jsonb));
  return true;
end;
$$;

-- ── 7. Function privileges: only these are callable by tenants.
revoke all on function public.submit_intake(text, jsonb, jsonb)         from public;
grant execute on function public.submit_intake(text, jsonb, jsonb)         to anon, authenticated, service_role;
revoke all on function public.get_sign_request(text)                   from public;
revoke all on function public.sign_sign_request(text, text, text, jsonb) from public;
revoke all on function public.intake_token_ok(text)                     from public;
revoke all on function public.get_intake_invite(text)                   from public;
grant execute on function public.get_sign_request(text)                   to anon, authenticated, service_role;
grant execute on function public.sign_sign_request(text, text, text, jsonb) to anon, authenticated, service_role;
grant execute on function public.intake_token_ok(text)                     to anon, authenticated, service_role;
grant execute on function public.get_intake_invite(text)                   to anon, authenticated, service_role;

-- ── 8. Storage: the "intake" bucket holds passports, registration cards and
--       the landlord's synced signature. Tenants may upload into their own
--       invite's folder (<token>/...) and nothing else: no listing, no
--       downloading, no overwriting. The landlord app uses the service key.
do $$
declare p record;
begin
  for p in
    select policyname
    from pg_policies
    where schemaname = 'storage' and tablename = 'objects'
      and (roles && array['public', 'anon', 'authenticated']::name[])
      and (coalesce(qual, '') || coalesce(with_check, '')) like '%intake%'
  loop
    execute format('drop policy %I on storage.objects', p.policyname);
  end loop;
end $$;

update storage.buckets set public = false where id = 'intake';

create policy "tenant uploads into their invite folder"
  on storage.objects
  for insert to anon
  with check (
    bucket_id = 'intake'
    and public.intake_token_ok((storage.foldername(name))[1])
  );

commit;

-- ── Check afterwards (run as a separate query): the drop-box tables should
--    have no policies left, and the intake bucket only the "tenant uploads"
--    one (plus any policies you have on other buckets).
-- select schemaname, tablename, policyname, roles, cmd from pg_policies
-- where (schemaname = 'public' and tablename in ('sign_requests','intake_invites','intake_submissions'))
--    or (schemaname = 'storage' and tablename = 'objects');
