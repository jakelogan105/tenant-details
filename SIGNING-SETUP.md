# Tenant signing — one-off setup

Signing links travel through the **drop-box** Supabase project (the same one
used for tenant intake), never the main database. Two steps:

## 1. Upload to your web directory
- `sign.html` (the tenant-facing signing page — handles condition reports AND leases)
- re-upload `index.html` (carries the report + lease features)
- `config.js` (the same one the intake form uses — download from Settings → tenant intake). With it deployed and the "short links" toggle on, signing links shrink to `https://<your-site>/sign.html#sg-…` instead of carrying the drop-box address.

## 2. Run once in the DROP-BOX project's SQL editor
```sql
create table sign_requests (
  token text primary key,
  payload jsonb,
  signed boolean default false,
  signer_name text,
  signature text,
  signed_at timestamptz,
  created_at timestamptz default now(),
  expires_at timestamptz
);
alter table sign_requests enable row level security;
-- no policies: tenants never touch the table directly
```
Then run **`sql/dropbox-lockdown.sql`** from this repo (safe to re-run). It
gives tenant pages a handful of functions that take a token and return or
change only that one row, and removes all direct anon access to
`sign_requests`, `intake_invites`, `intake_submissions` and the `intake`
storage bucket.

> Older setups created `"anon read"` / `"anon sign"` policies with
> `using (true)`. Those let anyone holding the public anon key (it is in
> `config.js`) list every signing request and invite. Running
> `sql/dropbox-lockdown.sql` removes them.

Trust model: tokens are long and random, and a token only ever unlocks its
own row — the anon key alone can list nothing. Links expire after 30 days
(expired rows no longer return the document), a request can be signed only
once, the tenant can add comments but can't edit the document, and the row is
deleted as soon as the signature is pulled into the report. Photos travel as
small embedded thumbnails; originals never leave the main project's private
storage. The landlord app uses the drop-box service key, so it is unaffected.
