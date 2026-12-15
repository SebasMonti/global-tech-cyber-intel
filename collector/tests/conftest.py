"""Infraestructura de pruebas.

Las pruebas NO usan datos ficticios en la aplicación: los feeds de ejemplo viven solo
aquí y se sirven mediante un transporte HTTP simulado para verificar el pipeline
completo (fetch → dedupe → IA → scoring → base de datos) contra un PostgreSQL real.
"""
from __future__ import annotations

import json
import os
import re
import shutil
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
from pathlib import Path

import pytest

HERE = Path(__file__).parent
TEST_CONFIG = HERE / "_config"
TEST_CONFIG.mkdir(exist_ok=True)
os.environ["INTEL_CONFIG_DIR"] = str(TEST_CONFIG)

import httpx  # noqa: E402
import psycopg  # noqa: E402

TEST_DB = os.getenv("TEST_DATABASE_URL", "postgresql://postgres@/intel_test?host=/tmp&port=54329")

SOURCES_YAML = """
cyber:
  - {id: bc, name: BleepingComputer, type: rss, tier: 2, url: "https://feeds.test/bc.xml"}
  - {id: thn, name: The Hacker News, type: rss, tier: 2, url: "https://feeds.test/thn.xml"}
  - {id: cisa, name: CISA News, type: rss, tier: 1, url: "https://feeds.test/cisa.xml"}
  - {id: broken, name: Fuente rota, type: rss, tier: 2, url: "https://feeds.test/broken.xml"}
tech:
  - {id: verge, name: The Verge, type: rss, tier: 2, url: "https://feeds.test/verge.xml"}
  - {id: gnews, name: Google News, type: googlenews, tier: 3, query: "ai"}
low_trust_domains: [spamblog.example]
trusted_domains: [reuters.com]
"""


def rss(items: list[dict]) -> bytes:
    body = []
    for it in items:
        pub = f"<pubDate>{format_datetime(it['date'])}</pubDate>" if it.get("date") else ""
        upd = f"<atom:updated>{it['updated'].isoformat()}</atom:updated>" if it.get("updated") else ""
        src = f'<source url="{it["src_url"]}">{it["src"]}</source>' if it.get("src") else ""
        body.append(
            f"<item><title>{it['title']}</title><link>{it['link']}</link>{pub}{upd}{src}"
            f"<description><![CDATA[{it.get('desc', '')}]]></description></item>"
        )
    return (
        '<?xml version="1.0"?><rss version="2.0" xmlns:atom="http://www.w3.org/2005/Atom"><channel>'
        "<title>t</title><link>https://x</link><description>d</description><language>en-us</language>"
        + "".join(body) + "</channel></rss>"
    ).encode()


class FakeWeb:
    """Servidor HTTP simulado: feeds, KEV, NVD, EPSS y un proveedor de IA."""

    def __init__(self):
        now = datetime.now(timezone.utc)
        self.now = now
        self.ai_requests: list[dict] = []
        self.ai_mode = "ok"
        self.feeds = {
            "bc.xml": rss([
                {"title": "Acme Corp confirms ransomware attack disrupted operations",
                 "link": "https://www.bleepingcomputer.com/news/security/acme-ransomware/?utm_source=rss",
                 "date": now - timedelta(hours=2),
                 "desc": "Acme Corp confirmed a ransomware attack by the Qilin gang that disrupted manufacturing in Germany."},
                {"title": "Critical Fortinet flaw CVE-2026-11111 actively exploited in attacks",
                 "link": "https://www.bleepingcomputer.com/news/security/fortinet-cve/",
                 "date": now - timedelta(hours=1),
                 "desc": "Fortinet warns CVE-2026-11111 is exploited in the wild. CISA added it to KEV."},
                {"title": "Old breach story from last month",
                 "link": "https://www.bleepingcomputer.com/news/security/old/",
                 "date": now - timedelta(days=40), "desc": "Ancient news."},
            ]),
            "thn.xml": rss([
                {"title": "Acme Corp Confirms Ransomware Attack That Disrupted Operations",
                 "link": "https://thehackernews.com/2026/12/acme-ransomware.html",
                 "date": now - timedelta(hours=1, minutes=30),
                 "desc": "The company said the incident is under investigation. Qilin claimed responsibility."},
                {"title": "Hackers exploit Fortinet FortiOS bug (CVE-2026-11111) to breach networks",
                 "link": "https://thehackernews.com/2026/12/fortinet.html",
                 "date": now - timedelta(minutes=50),
                 "desc": "Attackers are exploiting CVE-2026-11111 in FortiOS SSL-VPN."},
            ]),
            "cisa.xml": rss([
                {"title": "CISA Adds One Known Exploited Vulnerability to Catalog",
                 "link": "https://www.cisa.gov/news-events/alerts/2026/12/14/cisa-adds-one-kev",
                 "date": now - timedelta(minutes=40),
                 "desc": "CVE-2026-11111 Fortinet FortiOS Out-of-Bounds Write Vulnerability."},
            ]),
            "verge.xml": rss([
                {"title": "Nvidia unveils new Blackwell Ultra data center GPU",
                 "link": "https://www.theverge.com/2026/12/14/nvidia-gpu",
                 "date": now - timedelta(hours=3), "desc": "Nvidia announced a new GPU for AI data centers."},
                {"title": "Item without date",
                 "link": "https://www.theverge.com/2026/12/14/nodate", "desc": "No date here."},
            ]),
        }
        self.gnews = rss([
            {"title": "Nvidia unveils new Blackwell Ultra data center GPU - Reuters",
             "link": "https://news.google.com/rss/articles/abc", "date": now - timedelta(hours=2),
             "src": "Reuters", "src_url": "https://www.reuters.com"},
            {"title": "Sketchy AI rumor - Spam Blog", "link": "https://news.google.com/rss/articles/zzz",
             "date": now - timedelta(hours=2), "src": "Spam Blog", "src_url": "https://spamblog.example"},
        ])

    def handler(self, request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        host = request.url.host
        if host == "feeds.test":
            name = request.url.path.strip("/")
            if name == "broken.xml":
                return httpx.Response(500, text="boom")
            return httpx.Response(200, content=self.feeds[name])
        if host == "news.google.com":
            return httpx.Response(200, content=self.gnews)
        if "known_exploited_vulnerabilities" in url:
            return httpx.Response(200, json={"vulnerabilities": [
                {"cveID": "CVE-2026-11111", "vendorProject": "Fortinet", "product": "FortiOS",
                 "vulnerabilityName": "Fortinet FortiOS Out-of-Bounds Write", "dateAdded": self.now.date().isoformat(),
                 "shortDescription": "Out-of-bounds write.", "requiredAction": "Apply updates.",
                 "dueDate": (self.now.date() + timedelta(days=21)).isoformat(),
                 "knownRansomwareCampaignUse": "Unknown", "cwes": ["CWE-787"]},
                {"cveID": "CVE-2019-0001", "vendorProject": "Old", "product": "Thing", "vulnerabilityName": "old",
                 "dateAdded": "2021-11-03", "shortDescription": "old", "requiredAction": "x", "dueDate": "2021-11-17",
                 "knownRansomwareCampaignUse": "Known"},
            ]})
        if host == "services.nvd.nist.gov":
            return httpx.Response(200, json={"resultsPerPage": 2, "startIndex": 0, "totalResults": 2, "vulnerabilities": [
                {"cve": {"id": "CVE-2026-11111", "published": "2026-12-13T10:00:00.000", "lastModified": "2026-12-14T10:00:00.000",
                         "vulnStatus": "Analyzed", "descriptions": [{"lang": "en", "value": "An out-of-bounds write in FortiOS allows RCE."}],
                         "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL",
                                                                                        "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}]},
                         "weaknesses": [{"description": [{"value": "CWE-787"}]}],
                         "configurations": [{"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*",
                                                                     "versionEndExcluding": "7.4.5"}]}]}]}},
                {"cve": {"id": "CVE-2026-22222", "published": "2026-12-13T10:00:00.000", "lastModified": "2026-12-14T10:00:00.000",
                         "vulnStatus": "Analyzed", "descriptions": [{"lang": "en", "value": "Low severity bug."}],
                         "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": 3.1, "baseSeverity": "LOW"}}]}}},
            ]})
        if host == "api.first.org":
            ids = request.url.params.get("cve", "").split(",")
            return httpx.Response(200, json={"data": [{"cve": c, "epss": "0.92", "percentile": "0.99"} for c in ids if c]})
        if host == "ai.test":
            return self.ai(request)
        return httpx.Response(404, text="unknown host " + host)

    def ai(self, request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        self.ai_requests.append(body)
        if self.ai_mode == "429":
            return httpx.Response(429, text="quota")
        user = body["messages"][-1]["content"]
        if "Traduce" in body["messages"][0]["content"]:
            ids = re.findall(r"(CVE-\d{4}-\d+):", user)
            content = {"items": [{"id": i, "es": f"Traducción de {i}"} for i in ids]}
        else:
            ids = [int(x) for x in re.findall(r"### id=(\d+)", user)]
            items = []
            for i in ids:
                block = user.split(f"### id={i}")[1].split("### id=")[0]
                cyber = "ciberseguridad" in user
                it = {"id": i, "title_es": "Título en español " + str(i), "summary_es": "Qué pasó. Por qué importa. Impacto.",
                      "tags": ["prueba"], "region": "Global", "is_old_event": False,
                      "factors": {"global_impact": 7, "severity": 8, "affected_scale": 6, "org_prominence": 7,
                                  "novelty": 8, "tech_relevance": 7}}
                if cyber:
                    it.update({"category": "Ransomware" if "Acme" in block else "Exploited Vulnerabilities",
                               "affected_org": "Acme Corp" if "Acme" in block else "Fortinet",
                               # El modelo "alucina" un actor que no está en el texto del lote Fortinet:
                               "threat_actor": "Qilin" if "Acme" in block else "Volt Typhoon",
                               "actor_attribution": "el propio grupo (no verificado)",
                               "country": "Alemania" if "Acme" in block else None,
                               "attack_type": "Ransomware" if "Acme" in block else "Vulnerability Exploitation",
                               "incident_date": "2026-12-12", "impact": "Interrupción de operaciones",
                               "status": "Confirmado", "verification": "confirmado",
                               "cves": ["CVE-2099-99999"]})  # CVE inventado: debe descartarse
                else:
                    it.update({"category": "Procesadores (NVIDIA, AMD, Intel)"})
                items.append(it)
            content = {"items": items}
        return httpx.Response(200, json={"choices": [{"message": {"content": json.dumps(content)}}]})


@pytest.fixture()
def web():
    return FakeWeb()


@pytest.fixture()
def http(web):
    return httpx.Client(transport=httpx.MockTransport(web.handler), follow_redirects=True)


@pytest.fixture()
def db():
    (TEST_CONFIG / "sources.yaml").write_text(SOURCES_YAML)
    shutil.copy(HERE.parent.parent / "config" / "notifications.yaml", TEST_CONFIG / "notifications.yaml")
    try:
        with psycopg.connect(TEST_DB, autocommit=True) as c:
            c.execute("drop schema public cascade; create schema public;")
    except psycopg.OperationalError:
        pytest.skip("PostgreSQL de pruebas no disponible (define TEST_DATABASE_URL)")
    from intel.db import DB
    d = DB(TEST_DB)
    d.init_schema()
    yield d
    d.close()
