"""Vulnerabilidades: NIST NVD (API 2.0), CISA KEV y FIRST EPSS. Todas gratuitas."""
from __future__ import annotations

import logging
import time
from datetime import date, datetime, timedelta, timezone

import httpx

from .db import DB

log = logging.getLogger(__name__)

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
EPSS_URL = "https://api.first.org/data/v1/epss"


def _d(s: str | None) -> date | None:
    try:
        return date.fromisoformat(s[:10]) if s else None
    except ValueError:
        return None


def _dt(s: str | None) -> datetime | None:
    if not s:
        return None
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def parse_nvd_cve(cve: dict) -> dict:
    desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), None)
    metrics = cve.get("metrics", {}) or {}
    score = severity = vector = version = None
    for key, ver in (("cvssMetricV40", "4.0"), ("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0")):
        entries = metrics.get(key) or []
        if not entries:
            continue
        m = next((e for e in entries if e.get("type") == "Primary"), entries[0])
        data = m.get("cvssData", {})
        score = data.get("baseScore")
        severity = data.get("baseSeverity") or m.get("baseSeverity")
        vector = data.get("vectorString")
        version = ver
        break
    cwes = []
    for w in cve.get("weaknesses", []) or []:
        for d in w.get("description", []) or []:
            v = d.get("value")
            if v and v.startswith("CWE-") and v not in cwes:
                cwes.append(v)
    products: list[str] = []
    vendor = product = None
    for conf in cve.get("configurations", []) or []:
        for node in conf.get("nodes", []) or []:
            for match in node.get("cpeMatch", []) or []:
                if not match.get("vulnerable", True):
                    continue
                parts = (match.get("criteria") or "").split(":")
                if len(parts) > 5:
                    v, p, ver = parts[3], parts[4], parts[5]
                    vendor, product = vendor or v, product or p
                    label = f"{v} {p}".replace("_", " ")
                    if ver not in ("*", "-"):
                        label += f" {ver}"
                    else:
                        rng = match.get("versionEndExcluding") or match.get("versionEndIncluding")
                        if rng:
                            label += f" < {rng}" if match.get("versionEndExcluding") else f" ≤ {rng}"
                    if label not in products:
                        products.append(label)
    return {
        "cve_id": cve["id"],
        "description": desc,
        "cvss_score": score,
        "cvss_version": version,
        "cvss_vector": vector,
        "severity": (severity or ("SIN_PUNTUACION" if score is None else None)),
        "cwe": cwes,
        "vendor": vendor.replace("_", " ") if vendor else None,
        "product": product.replace("_", " ") if product else None,
        "affected_products": products[:20],
        "published_at": _dt(cve.get("published")),
        "last_modified": _dt(cve.get("lastModified")),
        "source_url": f"https://nvd.nist.gov/vuln/detail/{cve['id']}",
    }


class VulnCollector:
    def __init__(self, db: DB, client: httpx.Client, nvd_api_key: str = "", min_cvss: float = 7.0):
        self.db = db
        self.client = client
        self.key = nvd_api_key
        self.min_cvss = min_cvss
        self.delay = 0.8 if nvd_api_key else 6.5   # NVD: 50 req/30 s con clave, 5 req/30 s sin clave
        self._last_nvd = 0.0
        self.stats = {"kev_total": 0, "kev_new": 0, "nvd_seen": 0, "nvd_saved": 0, "epss_updated": 0, "kev_enriched": 0}

    def _nvd_get(self, params: dict) -> dict:
        wait = self.delay - (time.monotonic() - self._last_nvd)
        if wait > 0:
            time.sleep(wait)
        headers = {"apiKey": self.key} if self.key else {}
        for attempt in range(3):
            r = self.client.get(NVD_URL, params=params, headers=headers, timeout=60)
            self._last_nvd = time.monotonic()
            if r.status_code in (403, 429, 503) and attempt < 2:
                time.sleep(10 * (attempt + 1))
                continue
            r.raise_for_status()
            return r.json()
        raise RuntimeError("NVD no respondió")

    # ----------------------------------------------------------------- KEV
    def sync_kev(self) -> None:
        r = self.client.get(KEV_URL, timeout=60)
        r.raise_for_status()
        data = r.json()
        vulns = data.get("vulnerabilities", [])
        self.stats["kev_total"] = len(vulns)
        known_kev = self.db.kev_ids()
        existing = self.db.vuln_ids([v["cveID"] for v in vulns if v.get("cveID") not in known_kev])
        for v in vulns:
            cid = v.get("cveID")
            if not cid or cid in known_kev:
                continue
            row = {
                "cve_id": cid,
                "kev": True,
                "kev_date_added": _d(v.get("dateAdded")),
                "kev_due_date": _d(v.get("dueDate")),
                "kev_ransomware": v.get("knownRansomwareCampaignUse"),
                "kev_required_action": v.get("requiredAction"),
                "kev_name": v.get("vulnerabilityName"),
                "vendor": v.get("vendorProject"),
                "product": v.get("product"),
                "source_url": f"https://nvd.nist.gov/vuln/detail/{cid}",
            }
            if cid not in existing:
                row["description"] = v.get("shortDescription")
                row["cwe"] = v.get("cwes") or []
            self.db.upsert_vuln(row)
            self.stats["kev_new"] += 1

    # ----------------------------------------------------------------- NVD
    def sync_nvd(self, since: datetime, extra_ids: set[str] | None = None) -> None:
        now = datetime.now(timezone.utc)
        since = max(since, now - timedelta(days=110))  # la API admite rangos de hasta 120 días
        fmt = "%Y-%m-%dT%H:%M:%S.000Z"
        start = 0
        kev = self.db.kev_ids()
        extra_ids = extra_ids or set()
        while True:
            data = self._nvd_get({
                "lastModStartDate": since.strftime(fmt), "lastModEndDate": now.strftime(fmt),
                "resultsPerPage": 2000, "startIndex": start,
            })
            items = data.get("vulnerabilities", [])
            self.stats["nvd_seen"] += len(items)
            known = self.db.vuln_ids([i["cve"]["id"] for i in items])
            for item in items:
                cve = item.get("cve", {})
                if cve.get("vulnStatus") == "Rejected":
                    continue
                row = parse_nvd_cve(cve)
                cid = row["cve_id"]
                keep = (
                    (row["cvss_score"] is not None and float(row["cvss_score"]) >= self.min_cvss)
                    or cid in kev or cid in known or cid in extra_ids
                )
                if keep:
                    self.db.upsert_vuln(row)
                    self.stats["nvd_saved"] += 1
            total = data.get("totalResults", 0)
            start += data.get("resultsPerPage", len(items)) or len(items)
            if start >= total or not items:
                break

    def enrich_ids(self, ids: list[str]) -> None:
        """Completa CVSS/productos para CVE concretos (KEV nuevas o mencionadas en noticias)."""
        for cid in ids:
            try:
                data = self._nvd_get({"cveId": cid})
            except Exception as exc:  # noqa: BLE001
                log.warning("NVD %s: %s", cid, exc)
                continue
            for item in data.get("vulnerabilities", []):
                if item["cve"]["id"] != cid:
                    continue
                self.db.upsert_vuln(parse_nvd_cve(item["cve"]))
                self.stats["kev_enriched"] += 1

    # ---------------------------------------------------------------- EPSS
    def _epss_get(self, chunk: list[str]) -> list[dict]:
        for attempt in range(3):
            try:
                r = self.client.get(EPSS_URL, params={"cve": ",".join(chunk)},
                                    headers={"Accept": "application/json"}, timeout=30)
                r.raise_for_status()
                return r.json().get("data", [])
            except (httpx.HTTPError, ValueError):
                if attempt == 2:
                    raise
                time.sleep(3 * (attempt + 1))
        return []

    def sync_epss(self, ids: list[str]) -> None:
        failed: Exception | None = None
        for i in range(0, len(ids), 80):
            try:
                data = self._epss_get(ids[i : i + 80])
            except Exception as exc:  # noqa: BLE001 — un lote fallido no debe impedir los demás
                failed = exc
                continue
            for row in data:
                try:
                    self.db.upsert_vuln({
                        "cve_id": row["cve"], "epss": float(row["epss"]), "epss_percentile": float(row["percentile"]),
                    })
                    self.stats["epss_updated"] += 1
                except (KeyError, ValueError):
                    continue
        if failed:
            raise failed
