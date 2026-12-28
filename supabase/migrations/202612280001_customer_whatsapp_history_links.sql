-- Cozinha Afetiva: acesso ao histórico por link individual enviado manualmente via WhatsApp.
-- Execute no SQL Editor do Supabase. Não altera pedidos nem produtos existentes.

begin;

-- Clientes passam a ser identificados pelo próprio cadastro, sem exigir Supabase Auth.
-- O acesso aos dados continuará acontecendo exclusivamente pelas Edge Functions (service role).
do $$
declare
  fk record;
begin
  for fk in
    select conname
    from pg_constraint
    where conrelid = 'public.customers'::regclass
      and contype = 'f'
      and confrelid = 'auth.users'::regclass
  loop
    execute format('alter table public.customers drop constraint %I', fk.conname);
  end loop;
end $$;

alter table public.customers
  alter column id set default gen_random_uuid(),
  add column if not exists phone_e164 text;

-- Normaliza números brasileiros já cadastrados quando possível.
update public.customers
set phone_e164 = case
  when regexp_replace(coalesce(phone, ''), '\\D', '', 'g') like '55%' 
       and length(regexp_replace(coalesce(phone, ''), '\\D', '', 'g')) in (12,13)
    then '+' || regexp_replace(phone, '\\D', '', 'g')
  when length(regexp_replace(coalesce(phone, ''), '\\D', '', 'g')) in (10,11)
    then '+55' || regexp_replace(phone, '\\D', '', 'g')
  else phone_e164
end
where phone_e164 is null and coalesce(phone, '') <> '';

create unique index if not exists customers_phone_e164_unique
  on public.customers (phone_e164)
  where phone_e164 is not null;

create table if not exists public.customer_access_links (
  id uuid primary key default gen_random_uuid(),
  customer_id uuid not null references public.customers(id) on delete cascade,
  token_hash text not null unique,
  expires_at timestamptz not null,
  revoked_at timestamptz,
  created_at timestamptz not null default now()
);

create index if not exists customer_access_links_customer_id_idx
  on public.customer_access_links(customer_id);

create index if not exists customer_access_links_expiry_idx
  on public.customer_access_links(expires_at);

alter table public.customer_access_links enable row level security;

-- Nenhuma policy pública: somente Edge Functions com service_role podem consultar/criar links.

commit;
