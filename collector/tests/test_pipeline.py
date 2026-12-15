"""Prueba funcional del pipeline completo contra PostgreSQL real."""
from intel.ai import AIClient
from intel.config import AIProvider, Settings
from intel.notify import Notifier
from intel.pipeline import Pipeline


def make_settings(**kw):
    s = Settings(database_url="x", ai_providers=[AIProvider("mock", "https://ai.test/v1", "k", "m")],
                 ai_min_prescore=0, fetch_workers=2)
    for k, v in kw.items():
        setattr(s, k, v)
    return s


def pipeline(db, http, settings=None):
    settings = settings or make_settings()
    return Pipeline(settings, db, http=http, ai=AIClient(settings.ai_providers, client=http), trigger="test")


def test_full_run(db, http, web):
    p = pipeline(db, http)
    out = p.run(["vulns", "cyber", "tech"])

    assert out["vulns"]["status"] == "success", out["vulns"]
    v = db.one("select * from vulnerabilities where cve_id = 'CVE-2026-11111'")
    assert v["kev"] and float(v["cvss_score"]) == 9.8 and float(v["epss"]) == 0.92
    assert v["exploitation_status"].startswith("Explotada activamente")
    assert v["priority_score"] == 100
    assert v["description_es"] == "Traducción de CVE-2026-11111"
    assert "fortinet fortios < 7.4.5" in v["affected_products"]
    assert db.one("select 1 as x from vulnerabilities where cve_id = 'CVE-2026-22222'") is None  # CVSS bajo

    # La fuente rota no detiene el módulo: queda 'partial' y se registra el error.
    assert out["cyber"]["status"] == "partial"
    assert any("Fuente rota" in e for e in out["cyber"]["errors"])
    health = db.one("select * from source_health where source_id = 'broken'")
    assert health["consecutive_failures"] == 1

    acme = db.q("select * from stories where module = 'cyber' and title_original ilike 'acme%'")
    assert len(acme) == 1, "dos medios sobre el mismo ataque deben consolidarse en una historia"
    acme = acme[0]
    assert acme["source_count"] == 2
    assert acme["ai_processed"] and acme["title_es"].startswith("Título en español")
    assert acme["threat_actor"] == "Qilin"                       # aparece en las fuentes → se conserva
    assert acme["country"] == "Alemania" and acme["status"] == "Confirmado"
    assert str(acme["incident_date"]) == "2026-12-12"
    arts = db.q("select url, url_canonical from articles where story_id = %s", (acme["id"],))
    assert any("utm_source" in a["url"] for a in arts), "se conserva el enlace original"

    forti = db.one("select * from stories where title_original ilike 'critical fortinet%'")
    assert forti["source_count"] == 2
    assert forti["threat_actor"] is None and "atribucion_descartada" in forti["flags"]
    assert forti["cves"] == ["CVE-2026-11111"]                  # CVE inventado por la IA descartado
    assert forti["importance_score"] >= 75                       # piso por estar en CISA KEV

    assert db.one("select 1 as x from articles where title ilike 'old breach%'") is None  # antigua en 1ª ejecución

    # Tecnología: Google News + The Verge consolidados; Reuters elevado a tier 2; spam marcado.
    nv = db.one("select * from stories where module='tech' and title_original ilike 'nvidia%'")
    assert nv["source_count"] == 2 and nv["category"] == "Procesadores (NVIDIA, AMD, Intel)"
    reuters = db.one("select * from articles where source_name = 'Reuters'")
    assert reuters["source_tier"] == 2 and reuters["title"].endswith("GPU")
    spam = db.one("select s.flags, a.source_tier from articles a join stories s on s.id = a.story_id where a.source_name = 'Spam Blog'")
    assert spam["source_tier"] == 4
    nodate = db.one("select date_flag from articles where title = 'Item without date'")
    assert nodate["date_flag"] == "fecha_incierta"

    runs = db.q("select job, status, stats from runs order by id")
    assert [r["job"] for r in runs] == ["vulns", "cyber", "tech"]
    ov = db.one("select * from v_overview")
    assert ov["cyber_total"] >= 3 and ov["last_success"] is not None and ov["next_run"] is not None
    assert db.q("select * from v_facets where facet = 'source'")


def test_second_run_is_idempotent_and_detects_updates(db, http, web):
    from datetime import timedelta
    pipeline(db, http).run(["cyber"])
    n_articles = db.one("select count(*) as n from articles")["n"]
    n_ai = len(web.ai_requests)

    # Nueva fuente sobre el mismo acontecimiento + actualización de una nota existente
    from tests.conftest import rss
    web.feeds["cisa.xml"] = rss([
        {"title": "CISA Adds One Known Exploited Vulnerability to Catalog",
         "link": "https://www.cisa.gov/news-events/alerts/2026/12/14/cisa-adds-one-kev",
         "date": web.now - timedelta(minutes=40), "updated": web.now,
         "desc": "CVE-2026-11111 Fortinet FortiOS Out-of-Bounds Write Vulnerability."},
        {"title": "Acme Corp ransomware attack confirmed, operations disrupted",
         "link": "https://therecord.media/acme-ransomware", "date": web.now - timedelta(minutes=10),
         "desc": "Acme says systems are being restored."},
    ])
    out = pipeline(db, http).run(["cyber"])
    assert out["cyber"]["stats"]["new_articles"] == 1
    assert out["cyber"]["stats"]["new_stories"] == 0
    assert out["cyber"]["stats"]["updated_stories"] == 2
    acme = db.one("select * from stories where title_original ilike 'acme%'")
    assert acme["source_count"] == 3 and not acme["ai_needs_refresh"]
    assert db.one("select count(*) as n from articles")["n"] == n_articles + 1
    assert len(web.ai_requests) > n_ai, "las historias actualizadas se vuelven a analizar"


def test_ai_quota_exhausted_falls_back_to_heuristics(db, http, web):
    web.ai_mode = "429"
    import intel.ai as ai_mod
    ai_mod.time.sleep = lambda s: None
    out = pipeline(db, http).run(["cyber"])
    assert out["cyber"]["status"] == "partial"
    st = db.q("select * from stories where module = 'cyber'")
    assert st and all(not s["ai_processed"] and "sin_ia" in s["flags"] for s in st)
    assert all(s["importance_score"] is not None for s in st)
    # La próxima ejecución con cuota disponible las procesa.
    web.ai_mode = "ok"
    pipeline(db, http).run(["cyber"])
    assert all(s["ai_processed"] for s in db.q("select * from stories where module='cyber'"))


def test_without_ai_still_collects(db, http):
    s = make_settings(ai_providers=[])
    out = pipeline(db, http, s).run(["tech"])
    assert out["tech"]["status"] == "success"
    assert out["tech"]["stats"]["ai_skipped"] == "IA no configurada"


def test_notifications_rules_and_dedupe(db, http, web):
    pipeline(db, http).run(["vulns", "cyber"])
    s = make_settings(telegram_bot_token="t", telegram_chat_id="c")
    sent = []
    n = Notifier(s, db, http, rules={
        "enabled": True, "channels": ["telegram"], "max_per_run": 1, "max_age_hours": 6,
        "quiet_hours": {"enabled": False},
        "rules": {"critical_cyberattack": {"enabled": True, "module": "cyber", "min_score": 0, "description": "x"},
                  "kev_new": {"enabled": True, "min_cvss": 0, "description": "kev"}},
    })
    n.send_telegram = lambda text: sent.append(text)
    res = n.run()
    assert res["pending"] >= 2
    assert len(sent) == 2                      # 1 individual + 1 resumen (digest)
    assert "Resumen" in sent[1]
    # No se repiten alertas ya enviadas
    sent.clear()
    assert n.run()["pending"] == 0 and not sent
    # La carga inicial del catálogo KEV (entradas antiguas) no genera alertas
    assert db.one("select 1 as x from notifications where entity_id = 'CVE-2019-0001'") is None
