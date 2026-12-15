"""Acceso a PostgreSQL (Supabase u otro). El recolector escribe con conexión directa."""
from __future__ import annotations

import json
from datetime import datetime, timedelta
from pathlib import Path

import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from .config import ROOT

SCHEMA_PATH = ROOT / "supabase" / "schema.sql"


class DB:
    def __init__(self, url: str):
        if not url:
            raise RuntimeError("Falta DATABASE_URL (cadena de conexión PostgreSQL).")
        # prepare_threshold=None: compatible con el pooler de Supabase (modo transacción).
        self.conn = psycopg.connect(url, row_factory=dict_row, autocommit=True, prepare_threshold=None)

    def close(self):
        self.conn.close()

    def q(self, sql: str, params=None) -> list[dict]:
        with self.conn.cursor() as cur:
            cur.execute(sql, params)
            return cur.fetchall() if cur.description else []

    def one(self, sql: str, params=None) -> dict | None:
        rows = self.q(sql, params)
        return rows[0] if rows else None

    def init_schema(self, path: Path = SCHEMA_PATH):
        with self.conn.cursor() as cur:
            cur.execute(path.read_text(encoding="utf-8"))

    # ------------------------------------------------------------------ runs
    def start_run(self, job: str, trigger: str = "manual") -> int:
        return self.one("insert into runs (job, trigger) values (%s, %s) returning id", (job, trigger))["id"]

    def finish_run(self, run_id: int, status: str, stats: dict, errors: list, next_run: datetime):
        self.q(
            "update runs set finished_at = now(), status = %s, stats = %s, errors = %s, next_run_at = %s where id = %s",
            (status, Jsonb(stats), Jsonb(errors), next_run, run_id),
        )

    def last_success(self, job: str) -> datetime | None:
        row = self.one(
            "select max(started_at) as t from runs where job = %s and status in ('success','partial')", (job,)
        )
        return row["t"] if row else None

    def close_stale_runs(self):
        """Marca como error ejecuciones que quedaron 'running' (p. ej. el runner se canceló)."""
        self.q(
            "update runs set status = 'error', finished_at = now(), "
            "errors = errors || '[\"ejecución interrumpida (timeout o cancelación)\"]'::jsonb "
            "where status = 'running' and started_at < now() - interval '45 minutes'"
        )

    # --------------------------------------------------------- source health
    def source_health(self) -> dict[str, dict]:
        return {r["source_id"]: r for r in self.q("select * from source_health")}

    def update_source_health(self, src: dict, url: str, error: str | None, items: int,
                             etag: str | None, last_modified: str | None, not_modified: bool):
        if error:
            self.q(
                """insert into source_health (source_id, module, name, url, last_error, last_error_at, consecutive_failures)
                   values (%s,%s,%s,%s,%s,now(),1)
                   on conflict (source_id) do update set last_error = excluded.last_error, last_error_at = now(),
                     consecutive_failures = source_health.consecutive_failures + 1, name = excluded.name, url = excluded.url""",
                (src["id"], src["module"], src["name"], url, error),
            )
        else:
            self.q(
                """insert into source_health (source_id, module, name, url, last_ok, consecutive_failures, items_last, etag, last_modified_hdr)
                   values (%s,%s,%s,%s,now(),0,%s,%s,%s)
                   on conflict (source_id) do update set last_ok = now(), consecutive_failures = 0,
                     items_last = case when %s then source_health.items_last else excluded.items_last end,
                     etag = coalesce(excluded.etag, source_health.etag),
                     last_modified_hdr = coalesce(excluded.last_modified_hdr, source_health.last_modified_hdr),
                     name = excluded.name, url = excluded.url""",
                (src["id"], src["module"], src["name"], url, items, etag, last_modified, not_modified),
            )

    # --------------------------------------------------------------- articles
    def article_by_canonical(self, canon: str) -> dict | None:
        return self.one("select id, story_id, updated_at_src from articles where url_canonical = %s", (canon,))

    def known_canonicals(self, canons: list[str]) -> dict[str, dict]:
        if not canons:
            return {}
        rows = self.q(
            "select url_canonical, id, story_id, updated_at_src from articles where url_canonical = any(%s)", (canons,)
        )
        return {r["url_canonical"]: r for r in rows}

    def insert_article(self, story_id: int, module: str, a: dict) -> int | None:
        row = self.one(
            """insert into articles (story_id, module, url, url_canonical, title, excerpt, source_id, source_name,
                 source_domain, source_tier, country, lang, published_at, updated_at_src, date_flag, cves)
               values (%(story_id)s, %(module)s, %(url)s, %(url_canonical)s, %(title)s, %(excerpt)s, %(source_id)s,
                 %(source_name)s, %(source_domain)s, %(source_tier)s, %(country)s, %(lang)s, %(published_at)s,
                 %(updated_at_src)s, %(date_flag)s, %(cves)s)
               on conflict (url_canonical) do nothing returning id""",
            {**a, "story_id": story_id, "module": module},
        )
        return row["id"] if row else None

    def touch_article_update(self, article_id: int, updated: datetime, story_id: int):
        self.q("update articles set updated_at_src = %s where id = %s", (updated, article_id))
        self.q(
            "update stories set last_updated = now(), ai_needs_refresh = true, "
            "flags = array_remove(flags, 'sin_actualizaciones') where id = %s",
            (story_id,),
        )

    # ---------------------------------------------------------------- stories
    def recent_stories(self, module: str, days: int) -> list[dict]:
        return self.q(
            "select id, title_original, cves from stories where module = %s and first_seen >= now() - %s::interval",
            (module, f"{days} days"),
        )

    def create_story(self, module: str, s: dict) -> int:
        return self.one(
            """insert into stories (module, fingerprint, title_original, category, tags, cves, attack_type,
                 published_at, prescore, flags, importance_score, importance_level, ai_processed, ai_needs_refresh, country)
               values (%(module)s, %(fingerprint)s, %(title_original)s, %(category)s, %(tags)s, %(cves)s, %(attack_type)s,
                 %(published_at)s, %(prescore)s, %(flags)s, %(importance_score)s, %(importance_level)s, false, true, %(country)s)
               returning id""",
            {**s, "module": module},
        )["id"]

    def refresh_story_aggregates(self, story_id: int, *, new_source: bool):
        """Recalcula número de fuentes, fecha más antigua y CVE tras añadir artículos."""
        self.q(
            """update stories s set
                 source_count = a.n_domains,
                 published_at = least(s.published_at, a.min_pub),
                 cves = (select coalesce(array_agg(distinct c), '{}') from (
                           select unnest(s.cves) c union select unnest(a2.cves) from articles a2 where a2.story_id = s.id) x),
                 last_updated = case when %s then now() else s.last_updated end,
                 ai_needs_refresh = case when %s then true else s.ai_needs_refresh end
               from (select story_id, count(distinct coalesce(source_domain, source_name)) n_domains, min(published_at) min_pub
                     from articles where story_id = %s group by story_id) a
               where s.id = a.story_id""",
            (new_source, new_source, story_id),
        )

    def story_context(self, story_id: int) -> dict:
        story = self.one("select * from stories where id = %s", (story_id,))
        arts = self.q(
            "select title, excerpt, source_name, source_domain, source_tier, published_at, date_flag, country "
            "from articles where story_id = %s order by source_tier, published_at limit 8",
            (story_id,),
        )
        return {"story": story, "articles": arts}

    def stories_needing_ai(self, module: str, limit: int, min_prescore: int, max_attempts: int) -> list[int]:
        rows = self.q(
            """select id from stories
               where module = %s and ai_needs_refresh and ai_attempts < %s
                 and (prescore >= %s or source_count > 1)
                 and first_seen >= now() - interval '4 days'
               order by (not ai_processed) desc, prescore desc, last_updated desc
               limit %s""",
            (module, max_attempts, min_prescore, limit),
        )
        return [r["id"] for r in rows]

    def stories_heuristic_only(self, module: str) -> list[int]:
        return [r["id"] for r in self.q(
            "select id from stories where module = %s and ai_needs_refresh and not ai_processed", (module,))]

    def bump_ai_attempts(self, ids: list[int]):
        if ids:
            self.q("update stories set ai_attempts = ai_attempts + 1 where id = any(%s)", (ids,))

    def save_analysis(self, story_id: int, fields: dict):
        cols = ", ".join(f"{k} = %({k})s" for k in fields)
        self.q(f"update stories set {cols} where id = %(id)s", {**fields, "id": story_id})

    def has_kev(self, cves: list[str]) -> bool:
        if not cves:
            return False
        return bool(self.one("select 1 as x from vulnerabilities where kev and cve_id = any(%s) limit 1", (cves,)))

    # ------------------------------------------------------------- vulns
    def kev_ids(self) -> set[str]:
        return {r["cve_id"] for r in self.q("select cve_id from vulnerabilities where kev")}

    def vuln_ids(self, ids: list[str]) -> set[str]:
        if not ids:
            return set()
        return {r["cve_id"] for r in self.q("select cve_id from vulnerabilities where cve_id = any(%s)", (ids,))}

    def upsert_vuln(self, v: dict):
        cols = list(v.keys())
        updates = ", ".join(f"{c} = coalesce(excluded.{c}, vulnerabilities.{c})" for c in cols if c != "cve_id")
        self.q(
            f"insert into vulnerabilities ({', '.join(cols)}) values ({', '.join('%(' + c + ')s' for c in cols)}) "
            f"on conflict (cve_id) do update set {updates}, updated_at = now()",
            v,
        )

    def recompute_vuln_priority(self):
        self.q(
            """update vulnerabilities set
                 priority_score = least(100, round(coalesce(cvss_score, 5) * 7
                     + case when kev then 25 else 0 end
                     + case when coalesce(epss, 0) >= 0.5 then 10 when coalesce(epss, 0) >= 0.1 then 5 else 0 end
                     + case when kev_ransomware ilike 'known' then 5 else 0 end))::int,
                 exploitation_status = case
                     when kev then 'Explotada activamente (CISA KEV)'
                     when coalesce(epss, 0) >= 0.1 then 'Probabilidad de explotación alta (EPSS ' || round(epss * 100, 1) || '%)'
                     else 'Sin explotación conocida' end"""
        )

    def vulns_needing_translation(self, limit: int) -> list[dict]:
        return self.q(
            "select cve_id, description from vulnerabilities where description_es is null and description is not null "
            "and (kev or cvss_score >= 9) order by priority_score desc, published_at desc nulls last limit %s",
            (limit,),
        )

    def vulns_missing_epss(self, limit: int = 300) -> list[str]:
        return [r["cve_id"] for r in self.q(
            "select cve_id from vulnerabilities where epss is null and first_seen >= now() - interval '30 days' "
            "order by priority_score desc limit %s", (limit,))]

    def kev_missing_cvss(self, limit: int) -> list[str]:
        return [r["cve_id"] for r in self.q(
            "select cve_id from vulnerabilities where kev and cvss_score is null and published_at is null "
            "order by kev_date_added desc nulls last limit %s", (limit,))]

    # ------------------------------------------------------- notifications
    def notification_candidates(self, since: datetime) -> list[dict]:
        return self.q(
            "select * from stories where ai_processed and last_updated >= %s order by importance_score desc nulls last",
            (since,),
        )

    def new_kev_since(self, since: datetime) -> list[dict]:
        return self.q(
            "select * from vulnerabilities where kev and first_seen >= %s order by priority_score desc", (since,)
        )

    def mark_notified(self, entity_type: str, entity_id: str, channel: str, rule: str) -> bool:
        row = self.one(
            "insert into notifications (entity_type, entity_id, channel, rule) values (%s,%s,%s,%s) "
            "on conflict do nothing returning id",
            (entity_type, entity_id, channel, rule),
        )
        return row is not None

    def already_notified(self, entity_type: str, entity_id: str) -> bool:
        return bool(self.one(
            "select 1 as x from notifications where entity_type = %s and entity_id = %s", (entity_type, entity_id)))

    # ------------------------------------------------------------- export
    def export_month(self, month: str) -> list[dict]:
        start = datetime.fromisoformat(month + "-01")
        end = (start + timedelta(days=32)).replace(day=1)
        stories = self.q(
            "select * from stories where first_seen >= %s and first_seen < %s order by first_seen", (start, end))
        ids = [s["id"] for s in stories]
        arts = self.q("select * from articles where story_id = any(%s)", (ids,)) if ids else []
        by_story: dict[int, list] = {}
        for a in arts:
            by_story.setdefault(a["story_id"], []).append(a)
        for s in stories:
            s["articles"] = by_story.get(s["id"], [])
        return json.loads(json.dumps(stories, default=str))
