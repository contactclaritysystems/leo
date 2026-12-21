-- Léo — télés (YouTube sur les Samsung) — v1
-- Tables lues/écrites UNIQUEMENT par la fonction leo-tv (clé serveur). La page n'y a pas accès.

create table if not exists leo_tv_screens (
  id uuid primary key default gen_random_uuid(),
  family text not null,
  nom text not null,                  -- « salon », « chambre des enfants »…
  screen_id text not null,            -- identifiant YouTube de l'écran (appli YouTube de la télé)
  lounge_token text,
  token_expires timestamptz,
  st_device_id text,                  -- télé SmartThings correspondante (facultatif)
  par_defaut boolean not null default false,
  volume int not null default 30,
  created_at timestamptz not null default now()
);
create index if not exists leo_tv_screens_family on leo_tv_screens (family);
create unique index if not exists leo_tv_screens_unique on leo_tv_screens (family, screen_id);

create table if not exists leo_tv_oauth (
  family text primary key,
  access_token text not null,
  refresh_token text not null,
  expires_at timestamptz not null,
  updated_at timestamptz not null default now()
);

alter table leo_tv_screens enable row level security;
alter table leo_tv_oauth enable row level security;
revoke all on leo_tv_screens from anon, authenticated;
revoke all on leo_tv_oauth from anon, authenticated;
grant select, insert, update, delete on leo_tv_screens to service_role;
grant select, insert, update, delete on leo_tv_oauth to service_role;
