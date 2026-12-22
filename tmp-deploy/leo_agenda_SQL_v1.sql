-- Léo — agenda familial v1
-- Table lue/écrite UNIQUEMENT par la fonction leo-agenda (clé serveur). La page n'y a pas accès.
create table if not exists leo_agenda (
  id uuid primary key default gen_random_uuid(),
  family text not null,
  titre text not null,
  quand timestamptz not null,               -- 1re date (heure de Paris convertie)
  journee boolean not null default false,   -- toute la journée (pas d'heure)
  pour text,                                -- prénom concerné, vide = toute la famille
  recurrence text not null default 'aucune' check (recurrence in ('aucune','quotidien','hebdo','mensuel','annuel')),
  rappel_min int not null default 15,       -- minutes avant (journée : rappel le matin)
  dernier_rappel timestamptz,               -- occurrence déjà rappelée
  created_at timestamptz not null default now()
);
create index if not exists leo_agenda_famille on leo_agenda (family, quand);
alter table leo_agenda enable row level security;
revoke all on leo_agenda from anon, authenticated;
grant all on leo_agenda to service_role;
