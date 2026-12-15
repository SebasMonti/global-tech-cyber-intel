-- =====================================================================
-- Global Tech & Cyber Intelligence Dashboard — esquema PostgreSQL
-- Compatible con Supabase (plan gratuito) y con cualquier PostgreSQL 14+.
-- Es idempotente: se puede ejecutar varias veces sin perder datos.
-- =====================================================================

create extension if not exists pg_trgm;

-- Roles que usa Supabase/PostgREST. En Supabase ya existen; en un
-- PostgreSQL local se crean vacíos para que las políticas RLS compilen.
do $$
begin
  if not exists (select 1 from pg_roles where rolname = 'anon') then
    create role anon nologin;
  end if;
  if not exists (select 1 from pg_roles where rolname = 'authenticated') then
    create role authenticated nologin;
  end if;
end $$;

-- ---------------------------------------------------------------------
-- Historias: un acontecimiento consolidado (puede tener varias fuentes)
-- ---------------------------------------------------------------------
create table if not exists stories (
  id               bigserial primary key,
  module           text not null check (module in ('tech', 'cyber')),
  fingerprint      text not null,
  title_original   text not null,
  title_es         text,
  summary_es       text,
  category         text,
  tags             text[] not null default '{}',
  region           text,
  country          text,

  -- Campos específicos de ciberseguridad
  affected_org     text,
  attack_type      text,
  threat_actor     text,             -- solo si una fuente confiable lo atribuye
  actor_attribution text,            -- quién lo atribuye (ej. "Mandiant")
  incident_date    date,             -- fecha del incidente (≠ publicación)
  cves             text[] not null default '{}',
  impact           text,
  status           text check (status in ('En investigación', 'Confirmado', 'Mitigado', 'Sin información suficiente')),
  verification     text check (verification in ('confirmado', 'reportado', 'no_verificado')),

  -- Priorización
  importance_score int check (importance_score between 0 and 100),
  importance_level text check (importance_level in ('Crítica', 'Alta', 'Media', 'Baja')),
  score_breakdown  jsonb,
  prescore         int not null default 0,   -- puntuación heurística previa a la IA

  -- Calidad / trazabilidad
  flags            text[] not null default '{}',
  ai_processed     boolean not null default false,
  ai_model         text,
  ai_needs_refresh boolean not null default true,
  ai_attempts      int not null default 0,
  source_count     int not null default 1,
  published_at     timestamptz,              -- publicación más antigua conocida
  first_seen       timestamptz not null default now(),
  last_updated     timestamptz not null default now(),  -- última vez que llegó info nueva
  analyzed_at      timestamptz
);

create index if not exists stories_module_seen_idx   on stories (module, first_seen desc);
create index if not exists stories_module_pub_idx    on stories (module, published_at desc);
create index if not exists stories_score_idx         on stories (module, importance_score desc);
create index if not exists stories_cves_idx          on stories using gin (cves);
create index if not exists stories_tags_idx          on stories using gin (tags);
create index if not exists stories_title_trgm_idx    on stories using gin (title_original gin_trgm_ops);
create index if not exists stories_title_es_trgm_idx on stories using gin (title_es gin_trgm_ops);
create index if not exists stories_refresh_idx       on stories (module, ai_needs_refresh) where ai_needs_refresh;

-- ---------------------------------------------------------------------
-- Artículos: cada nota de cada medio. Se conservan los enlaces originales.
-- ---------------------------------------------------------------------
create table if not exists articles (
  id             bigserial primary key,
  story_id       bigint not null references stories(id) on delete cascade,
  module         text not null check (module in ('tech', 'cyber')),
  url            text not null,
  url_canonical  text not null unique,
  title          text not null,
  excerpt        text,
  source_id      text,
  source_name    text not null,
  source_domain  text,
  source_tier    int not null default 3,     -- 1 oficial/primaria, 2 especializada, 3 descubrimiento
  country        text,
  lang           text,
  published_at   timestamptz,
  updated_at_src timestamptz,               -- fecha "updated" que publica el feed
  fetched_at     timestamptz not null default now(),
  date_flag      text,                      -- fecha_incierta | fecha_futura | posible_republicacion
  cves           text[] not null default '{}'
);

create index if not exists articles_story_idx   on articles (story_id);
create index if not exists articles_source_idx  on articles (source_name);
create index if not exists articles_fetched_idx on articles (module, fetched_at desc);

-- ---------------------------------------------------------------------
-- Vulnerabilidades (NIST NVD + CISA KEV + FIRST EPSS)
-- ---------------------------------------------------------------------
create table if not exists vulnerabilities (
  cve_id              text primary key,
  description         text,
  description_es      text,
  cvss_score          numeric(3,1),
  cvss_version        text,
  cvss_vector         text,
  severity            text,                 -- CRITICAL / HIGH / MEDIUM / LOW / NONE / SIN_PUNTUACION
  cwe                 text[] not null default '{}',
  vendor              text,
  product             text,
  affected_products   text[] not null default '{}',
  kev                 boolean not null default false,
  kev_date_added      date,
  kev_due_date        date,
  kev_ransomware      text,
  kev_required_action text,
  kev_name            text,
  epss                numeric(6,5),
  epss_percentile     numeric(6,5),
  exploitation_status text,
  priority_score      int not null default 0,
  published_at        timestamptz,
  last_modified       timestamptz,
  source_url          text,
  first_seen          timestamptz not null default now(),
  updated_at          timestamptz not null default now()
);

create index if not exists vulns_priority_idx on vulnerabilities (priority_score desc);
create index if not exists vulns_pub_idx      on vulnerabilities (published_at desc);
create index if not exists vulns_kev_idx      on vulnerabilities (kev, kev_date_added desc);

-- ---------------------------------------------------------------------
-- Registro de ejecuciones y salud de fuentes
-- ---------------------------------------------------------------------
create table if not exists runs (
  id           bigserial primary key,
  job          text not null,               -- tech | cyber | vulns
  started_at   timestamptz not null default now(),
  finished_at  timestamptz,
  status       text not null default 'running' check (status in ('running', 'success', 'partial', 'error')),
  stats        jsonb not null default '{}',
  errors       jsonb not null default '[]',
  next_run_at  timestamptz,
  trigger      text
);
create index if not exists runs_job_idx on runs (job, started_at desc);

create table if not exists source_health (
  source_id            text primary key,
  module               text,
  name                 text,
  url                  text,
  last_ok              timestamptz,
  last_error           text,
  last_error_at        timestamptz,
  consecutive_failures int not null default 0,
  items_last           int,
  etag                 text,
  last_modified_hdr    text
);

create table if not exists notifications (
  id          bigserial primary key,
  entity_type text not null,     -- story | vuln
  entity_id   text not null,
  channel     text not null,     -- telegram | email
  rule        text,
  sent_at     timestamptz not null default now(),
  unique (entity_type, entity_id, channel)
);

-- ---------------------------------------------------------------------
-- Vistas para el dashboard (PostgREST las expone como endpoints REST)
-- ---------------------------------------------------------------------
create or replace view v_overview with (security_invoker = true) as
select
  (select count(*) from stories where module = 'tech')                                         as tech_total,
  (select count(*) from stories where module = 'cyber')                                        as cyber_total,
  (select count(*) from stories where importance_level = 'Crítica'
      and first_seen >= date_trunc('day', now()))                                             as critical_today,
  (select count(*) from stories where module = 'cyber' and first_seen >= now() - interval '24 hours') as cyber_24h,
  (select count(*) from stories where module = 'tech'  and first_seen >= now() - interval '24 hours') as tech_24h,
  (select count(*) from vulnerabilities where kev)                                             as kev_total,
  (select count(*) from vulnerabilities where kev and kev_date_added >= current_date - 7)      as kev_7d,
  (select max(finished_at) from runs where status in ('success', 'partial'))                   as last_success,
  (select max(next_run_at) from runs)                                                          as next_run;

create or replace view v_last_runs with (security_invoker = true) as
select distinct on (job) job, id, started_at, finished_at, status, stats, errors, next_run_at
from runs
order by job, started_at desc;

create or replace view v_category_counts with (security_invoker = true) as
select module, coalesce(category, 'Sin clasificar') as category,
       count(*) filter (where first_seen >= now() - interval '7 days') as last_7d,
       count(*) as total
from stories
group by module, coalesce(category, 'Sin clasificar');

create or replace view v_daily_counts with (security_invoker = true) as
select date_trunc('day', first_seen)::date as day, module,
       count(*) as total,
       count(*) filter (where importance_level = 'Crítica') as critical,
       count(*) filter (where importance_level = 'Alta') as high
from stories
group by 1, 2;

create or replace view v_facets with (security_invoker = true) as
select module, 'category' as facet, category as value, count(*) as n from stories where category is not null group by 1, 3
union all
select module, 'attack_type', attack_type, count(*) from stories where attack_type is not null group by 1, 3
union all
select module, 'country', country, count(*) from stories where country is not null group by 1, 3
union all
select module, 'threat_actor', threat_actor, count(*) from stories where threat_actor is not null group by 1, 3
union all
select module, 'source', source_name, count(distinct story_id) from articles group by 1, 3;

-- ---------------------------------------------------------------------
-- Seguridad: lectura pública (anon) y escritura solo con service_role /
-- conexión directa del recolector (que no pasa por RLS).
-- ---------------------------------------------------------------------
alter table stories          enable row level security;
alter table articles         enable row level security;
alter table vulnerabilities  enable row level security;
alter table runs             enable row level security;
alter table source_health    enable row level security;
alter table notifications    enable row level security;

do $$
declare t text;
begin
  foreach t in array array['stories', 'articles', 'vulnerabilities', 'runs', 'source_health'] loop
    if not exists (select 1 from pg_policies where tablename = t and policyname = 'public read') then
      execute format('create policy "public read" on %I for select to anon, authenticated using (true)', t);
    end if;
    execute format('grant select on %I to anon, authenticated', t);
  end loop;
end $$;

-- source_health guarda ETags; no contiene secretos. notifications no se expone.
revoke all on notifications from anon, authenticated;

grant usage on schema public to anon, authenticated;
grant select on v_overview, v_last_runs, v_category_counts, v_daily_counts, v_facets to anon, authenticated;
