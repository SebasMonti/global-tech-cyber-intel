"""Orquestación de una ejecución completa: recolectar → deduplicar → IA → puntuar → guardar → notificar."""
from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone

import httpx
from psycopg.types.json import Jsonb

from . import heuristics, scoring
from .ai import AIClient, ProviderUnavailable, StoryInput, analyze_batch, iso, translate_vulns
from .config import CRON_MINUTE, Settings, load_sources
from .db import DB
from .dedupe import ClusterRef, find_cluster
from .fetch import FetchResult, RawItem, fetch_all, make_client, source_url
from .normalize import (canonical_url, domain_matches, extract_cves, fingerprint, next_run_at, utcnow,
                        validate_date)
from .notify import Notifier
from .vulns import VulnCollector

log = logging.getLogger(__name__)

REPUBLISH_MAX_DAYS = 14


class Pipeline:
    def __init__(self, settings: Settings, db: DB, *, http: httpx.Client | None = None,
                 ai: AIClient | None = None, trigger: str = "manual"):
        self.s = settings
        self.db = db
        self.http = http or make_client(settings.http_timeout)
        self.ai = ai if ai is not None else AIClient(settings.ai_providers)
        self.cfg = load_sources()
        self.trigger = trigger

    # ================================================================ NEWS
    def run_news(self, module: str) -> dict:
        run_id = self.db.start_run(module, self.trigger)
        stats = {"sources": 0, "sources_failed": 0, "items_fetched": 0, "new_articles": 0, "new_stories": 0,
                 "updated_stories": 0, "skipped_old": 0, "republished": 0, "ai_analyzed": 0, "ai_failed": 0,
                 "ai_calls_before": self.ai.calls}
        errors: list[str] = []
        status = "success"
        try:
            sources = [s for s in self.cfg.get(module, []) if s.get("enabled", True)]
            stats["sources"] = len(sources)
            results = fetch_all(sources, self.db.source_health(), self.s.fetch_workers, client=self.http)
            for res in results:
                self.db.update_source_health(res.source, source_url(res.source), res.error, len(res.items),
                                             res.etag, res.last_modified, res.not_modified)
                if res.error:
                    stats["sources_failed"] += 1
                    errors.append(f"{res.source['name']}: {res.error}")
            if sources and stats["sources_failed"] == len(sources):
                raise RuntimeError("todas las fuentes fallaron")
            touched = self._ingest(module, results, stats)
            self._heuristic_pass(module, touched)
            self._ai_pass(module, stats, errors)
            if stats["sources_failed"] or stats["ai_failed"]:
                status = "partial"
        except Exception as exc:  # noqa: BLE001
            log.exception("Fallo en módulo %s", module)
            errors.append(f"FATAL: {type(exc).__name__}: {exc}"[:500])
            status = "error"
        stats["ai_calls"] = self.ai.calls - stats.pop("ai_calls_before")
        self.db.finish_run(run_id, status, stats, errors[:60], next_run_at(minute=CRON_MINUTE))
        log.info("[%s] %s %s", module, status, stats)
        return {"status": status, "stats": stats, "errors": errors}

    def _ingest(self, module: str, results: list[FetchResult], stats: dict) -> set[int]:
        now = utcnow()
        last = self.db.last_success(module)
        first_run = last is None
        window_start = now - timedelta(hours=self.s.lookback_hours_first_run) if first_run else None

        items: list[RawItem] = [it for r in results for it in r.items]
        stats["items_fetched"] = len(items)
        canon = {id(it): canonical_url(it.url) for it in items}
        known = self.db.known_canonicals(list(set(canon.values())))

        refs = [ClusterRef(r["id"], r["title_original"], r["cves"] or [])
                for r in self.db.recent_stories(module, self.s.cluster_window_days)]
        trusted = self.cfg.get("trusted_domains", [])
        low_trust = self.cfg.get("low_trust_domains", [])
        touched: set[int] = set()
        seen_run: set[str] = set()

        # Las fuentes más fiables primero: son las que dan nombre a la historia.
        items.sort(key=lambda it: (it.tier, it.published or now))
        for it in items:
            cu = canon[id(it)]
            if cu in seen_run:
                continue
            seen_run.add(cu)
            if cu in known:
                k = known[cu]
                # Detectar actualizaciones de noticias ya conocidas (fecha 'updated' más reciente)
                if it.updated and (k["updated_at_src"] is None or it.updated > k["updated_at_src"] + timedelta(minutes=5)):
                    self.db.touch_article_update(k["id"], it.updated, k["story_id"])
                    touched.add(k["story_id"])
                    stats["updated_stories"] += 1
                continue

            pub, flag = validate_date(it.published, now, self.s.max_item_age_hours)
            if flag == "posible_republicacion":
                if first_run or pub < now - timedelta(days=REPUBLISH_MAX_DAYS):
                    stats["skipped_old"] += 1
                    continue
                stats["republished"] += 1
            elif window_start and pub < window_start:
                stats["skipped_old"] += 1
                continue

            tier = it.tier
            if not it.configured_source:
                if domain_matches(it.source_domain, trusted):
                    tier = min(tier, 2)
                elif domain_matches(it.source_domain, low_trust):
                    tier = 4
            cves = extract_cves(it.title, it.excerpt)
            article = {
                "url": it.url, "url_canonical": cu, "title": it.title[:500], "excerpt": it.excerpt or None,
                "source_id": it.source_id, "source_name": it.source_name[:120], "source_domain": it.source_domain,
                "source_tier": tier, "country": it.country, "lang": it.lang, "published_at": pub,
                "updated_at_src": it.updated, "date_flag": flag, "cves": cves,
            }

            ref = find_cluster(it.title, cves, refs)
            if ref is not None:
                if self.db.insert_article(ref.story_id, module, article):
                    stats["new_articles"] += 1
                    if ref.story_id not in touched:
                        stats["updated_stories"] += 1
                    touched.add(ref.story_id)
                    ref.cves = list(dict.fromkeys(ref.cves + cves))
                continue

            category, tags = heuristics.classify(module, it.title, it.excerpt)
            ps = heuristics.prescore(module, it.title, it.excerpt, tier, 1, self.db.has_kev(cves))
            flags = ["sin_ia"] + ([flag] if flag else []) + (["fuente_baja_confianza"] if tier >= 4 else [])
            sid = self.db.create_story(module, {
                "fingerprint": fingerprint(it.title), "title_original": it.title[:500], "category": category,
                "tags": tags, "cves": cves,
                "attack_type": heuristics.guess_attack_type(it.title, it.excerpt) if module == "cyber" else None,
                "published_at": pub, "prescore": ps, "flags": flags, "importance_score": ps,
                "importance_level": scoring.level_for(ps), "country": None,
            })
            if self.db.insert_article(sid, module, article):
                stats["new_articles"] += 1
            stats["new_stories"] += 1
            touched.add(sid)
            refs.append(ClusterRef(sid, it.title, cves))

        for sid in touched:
            self.db.refresh_story_aggregates(sid, new_source=True)
        return touched

    def _heuristic_pass(self, module: str, touched: set[int]):
        """Recalcula la puntuación provisional de las historias aún no analizadas por IA."""
        for sid in touched:
            ctx = self.db.story_context(sid)
            st, arts = ctx["story"], ctx["articles"]
            if not st or st["ai_processed"]:
                continue
            title = st["title_original"]
            text = " ".join((a["excerpt"] or "") for a in arts[:3])
            tiers = [a["source_tier"] for a in arts] or [3]
            ps = heuristics.prescore(module, title, text, min(tiers), st["source_count"], self.db.has_kev(st["cves"]))
            self.db.save_analysis(sid, {"prescore": ps, "importance_score": ps, "importance_level": scoring.level_for(ps)})

    def _story_input(self, sid: int) -> tuple[StoryInput, dict, list[dict]]:
        ctx = self.db.story_context(sid)
        st, arts = ctx["story"], ctx["articles"]
        titles = list(dict.fromkeys([st["title_original"]] + [a["title"] for a in arts]))
        excerpts = list(dict.fromkeys(a["excerpt"] for a in arts if a["excerpt"]))
        sources = list(dict.fromkeys((a["source_name"], a["source_tier"]) for a in arts))
        return (StoryInput(sid, st["module"], titles, excerpts, sources, iso(st["published_at"]), st["cves"] or []),
                st, arts)

    def _ai_pass(self, module: str, stats: dict, errors: list[str]):
        if not self.ai.providers:
            stats["ai_skipped"] = "IA no configurada"
            return
        ids = self.db.stories_needing_ai(module, self.s.ai_max_stories_per_run, self.s.ai_min_prescore,
                                         self.s.ai_max_attempts)
        bs = max(1, self.s.ai_batch_size)
        for i in range(0, len(ids), bs):
            if not self.ai.available:
                errors.append("IA: cuota agotada en todos los proveedores; se reintentará en la próxima ejecución")
                stats["ai_failed"] += len(ids) - i
                break
            batch = ids[i : i + bs]
            prepared = {sid: self._story_input(sid) for sid in batch}
            try:
                results, model = analyze_batch(self.ai, module, [p[0] for p in prepared.values()])
            except ProviderUnavailable as exc:
                errors.append(f"IA: {exc}"[:300])
                stats["ai_failed"] += len(batch)
                continue
            except Exception as exc:  # noqa: BLE001 — respuesta inválida: se reintenta en otra ejecución
                errors.append(f"IA (lote): {type(exc).__name__}: {exc}"[:300])
                self.db.bump_ai_attempts(batch)
                stats["ai_failed"] += len(batch)
                continue
            missing = [sid for sid in batch if sid not in results]
            self.db.bump_ai_attempts(missing)
            stats["ai_failed"] += len(missing)
            for sid, (fields, ai_flags) in results.items():
                self._save_ai(sid, fields, ai_flags, prepared[sid][1], prepared[sid][2], model)
                stats["ai_analyzed"] += 1

    def _save_ai(self, sid: int, f: dict, ai_flags: list[str], st: dict, arts: list[dict], model: str):
        module = st["module"]
        tiers = [a["source_tier"] for a in arts] or [3]
        low_trust = all(t >= 4 for t in tiers)
        republished = f.pop("is_old_event", False) or (arts and all(a["date_flag"] == "posible_republicacion" for a in arts))
        cves = sorted(set((st["cves"] or []) + f.get("cves", [])))
        score, level, breakdown = scoring.compute(
            module, f.pop("factors", {}), tiers, st["source_count"], low_trust=low_trust,
            has_kev=self.db.has_kev(cves), verification=f.get("verification"), republished=bool(republished),
        )
        keep = [x for x in (st["flags"] or []) if x in {"fecha_incierta", "fecha_futura", "posible_republicacion",
                                                         "fuente_baja_confianza"}]
        flags = list(dict.fromkeys(keep + ai_flags + (["posible_republicacion"] if republished else [])
                                   + (["fuente_unica"] if st["source_count"] <= 1 else [])))
        if module == "tech":
            f["country"] = None
            for k in ("affected_org", "attack_type", "threat_actor", "actor_attribution", "incident_date",
                      "impact", "status", "verification"):
                f.pop(k, None)
        f["cves"] = cves
        f.update({
            "importance_score": score, "importance_level": level, "flags": flags,
            "ai_processed": True, "ai_model": model, "ai_needs_refresh": False, "analyzed_at": utcnow(),
        })
        f["score_breakdown"] = Jsonb(breakdown)
        self.db.save_analysis(sid, f)

    # =============================================================== VULNS
    def run_vulns(self, story_cves: set[str] | None = None) -> dict:
        run_id = self.db.start_run("vulns", self.trigger)
        vc = VulnCollector(self.db, self.http, self.s.nvd_api_key, self.s.vuln_min_cvss)
        errors: list[str] = []
        steps_ok = 0
        last = self.db.last_success("vulns")
        since = (last - timedelta(hours=2)) if last else utcnow() - timedelta(days=7)
        for name, fn in (
            ("CISA KEV", vc.sync_kev),
            ("NIST NVD", lambda: vc.sync_nvd(since, story_cves)),
            ("NVD (detalles KEV)", lambda: vc.enrich_ids(self.db.kev_missing_cvss(40 if self.s.nvd_api_key else 8))),
            ("FIRST EPSS", lambda: vc.sync_epss(self.db.vulns_missing_epss())),
        ):
            try:
                fn()
                steps_ok += 1
            except Exception as exc:  # noqa: BLE001
                log.warning("%s falló: %s", name, exc)
                errors.append(f"{name}: {type(exc).__name__}: {exc}"[:300])
        self.db.recompute_vuln_priority()
        if self.ai.providers and self.ai.available and self.s.ai_translate_vulns > 0:
            todo = self.db.vulns_needing_translation(self.s.ai_translate_vulns)
            try:
                tr = translate_vulns(self.ai, [(v["cve_id"], v["description"]) for v in todo])
                for cid, es in tr.items():
                    self.db.upsert_vuln({"cve_id": cid, "description_es": es})
                vc.stats["translated"] = len(tr)
            except Exception as exc:  # noqa: BLE001
                errors.append(f"Traducción IA: {exc}"[:300])
        status = "success" if not errors else ("partial" if steps_ok else "error")
        self.db.finish_run(run_id, status, vc.stats, errors, next_run_at(minute=CRON_MINUTE))
        log.info("[vulns] %s %s", status, vc.stats)
        return {"status": status, "stats": vc.stats, "errors": errors}

    # =============================================================== NOTIFY
    def run_notify(self) -> dict:
        run_id = self.db.start_run("notify", self.trigger)
        n = Notifier(self.s, self.db, self.http)
        try:
            res = n.run()
            status = "partial" if n.errors else "success"
        except Exception as exc:  # noqa: BLE001
            res, status = {}, "error"
            n.errors.append(n._redact(str(exc))[:300])
        self.db.finish_run(run_id, status, res, n.errors, next_run_at(minute=CRON_MINUTE))
        return {"status": status, "stats": res, "errors": n.errors}

    # ================================================================== ALL
    def run(self, jobs: list[str]) -> dict:
        self.db.close_stale_runs()
        out = {}
        if "vulns" in jobs:
            out["vulns"] = self.run_vulns()
        for m in ("cyber", "tech"):
            if m in jobs:
                out[m] = self.run_news(m)
        if "notify" in jobs:
            out["notify"] = self.run_notify()
        return out
