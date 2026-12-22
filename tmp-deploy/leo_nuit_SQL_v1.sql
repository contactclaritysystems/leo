-- Léo — rangement de la mémoire la nuit v1 : journal (pour voir et ANNULER chaque nuit)
create table if not exists leo_memory_nights (
  id uuid primary key default gen_random_uuid(),
  family text not null,
  ran_at timestamptz not null default now(),
  actions jsonb not null default '[]'::jsonb,   -- [{type, ids, keep, avant, nouveau_id, texte, raison}]
  resume text,
  undone_at timestamptz
);
create index if not exists leo_nuits_fam on leo_memory_nights (family, ran_at desc);
alter table leo_memory_nights enable row level security;
revoke all on leo_memory_nights from anon, authenticated;
grant all on leo_memory_nights to service_role;
