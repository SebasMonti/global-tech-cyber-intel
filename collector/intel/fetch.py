"""Recolección: RSS/Atom, GDELT DOC API y Google News RSS."""
from __future__ import annotations

import logging
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import quote_plus

import feedparser
import httpx

from .config import USER_AGENT
from .normalize import clean_text, domain_of, struct_to_dt

log = logging.getLogger(__name__)

_gdelt_lock = threading.Lock()
_gdelt_last = [0.0]


@dataclass
class RawItem:
    title: str
    url: str
    excerpt: str
    published: datetime | None
    updated: datetime | None
    source_id: str
    source_name: str
    source_domain: str
    tier: int
    module: str
    lang: str | None = None
    country: str | None = None
    configured_source: bool = True   # False si el medio fue descubierto (GDELT/Google News)


@dataclass
class FetchResult:
    source: dict
    items: list[RawItem] = field(default_factory=list)
    error: str | None = None
    not_modified: bool = False
    etag: str | None = None
    last_modified: str | None = None
    elapsed: float = 0.0


def make_client(timeout: float = 20.0, transport: httpx.BaseTransport | None = None) -> httpx.Client:
    return httpx.Client(
        timeout=timeout,
        follow_redirects=True,
        headers={"User-Agent": USER_AGENT, "Accept": "application/rss+xml, application/atom+xml, application/xml, application/json, text/xml;q=0.9, */*;q=0.5"},
        transport=transport,
    )


def _parse_feed(content: bytes, src: dict) -> list[RawItem]:
    parsed = feedparser.parse(content)
    if parsed.bozo and not parsed.entries:
        raise ValueError(f"feed inválido: {parsed.bozo_exception!r}"[:300])
    lang = (parsed.feed.get("language") or "")[:5] or None
    items: list[RawItem] = []
    for e in parsed.entries[:100]:
        link = e.get("link") or ""
        title = clean_text(e.get("title"))
        if not link or not title:
            continue
        body = ""
        if e.get("summary"):
            body = e.get("summary")
        elif e.get("content"):
            body = e["content"][0].get("value", "")
        published = struct_to_dt(e.get("published_parsed")) or struct_to_dt(e.get("created_parsed"))
        updated = struct_to_dt(dict.get(e, "updated_parsed"))
        if published is None and updated is not None:
            published = updated
        source_name = src["name"]
        source_domain = domain_of(link)
        configured = True
        tier = int(src.get("tier", 2))
        if src.get("type") == "googlenews":
            # "Titular - Medio": el medio real viene en <source>.
            s = e.get("source") or {}
            if s.get("title"):
                source_name = clean_text(s.get("title"))
                if title.endswith(" - " + source_name):
                    title = title[: -len(source_name) - 3].strip()
            if s.get("href"):
                source_domain = domain_of(s.get("href"))
            configured = False
        items.append(
            RawItem(
                title=title,
                url=link,
                excerpt=clean_text(body, 900),
                published=published,
                updated=updated if updated and published and updated > published else None,
                source_id=src["id"],
                source_name=source_name,
                source_domain=source_domain,
                tier=tier,
                module=src["module"],
                lang=lang,
                configured_source=configured,
            )
        )
    return items


def _gdelt_url(query: str, timespan: str = "3h") -> str:
    return (
        "https://api.gdeltproject.org/api/v2/doc/doc?query="
        + quote_plus(query)
        + f"&mode=artlist&format=json&maxrecords=75&sort=datedesc&timespan={timespan}"
    )


def _parse_gdelt(payload: dict, src: dict) -> list[RawItem]:
    out: list[RawItem] = []
    for a in payload.get("articles", []) or []:
        url, title = a.get("url"), clean_text(a.get("title"))
        if not url or not title:
            continue
        seen = None
        if a.get("seendate"):
            try:
                seen = datetime.strptime(a["seendate"], "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc)
            except ValueError:
                seen = None
        out.append(
            RawItem(
                title=title,
                url=url,
                excerpt="",
                published=seen,
                updated=None,
                source_id=src["id"],
                source_name=a.get("domain") or src["name"],
                source_domain=(a.get("domain") or domain_of(url)).lower(),
                tier=int(src.get("tier", 3)),
                module=src["module"],
                lang=(a.get("language") or "")[:20] or None,
                country=a.get("sourcecountry") or None,
                configured_source=False,
            )
        )
    return out


def source_url(src: dict) -> str:
    if src.get("type") == "gdelt":
        return _gdelt_url(src["query"])
    if src.get("type") == "googlenews":
        return (
            "https://news.google.com/rss/search?q="
            + quote_plus(src["query"])
            + "&hl=en-US&gl=US&ceid=US:en"
        )
    return src["url"]


def fetch_source(client: httpx.Client, src: dict, health: dict | None = None) -> FetchResult:
    res = FetchResult(source=src)
    t0 = time.monotonic()
    headers = {}
    if health and src.get("type", "rss") == "rss":
        if health.get("etag"):
            headers["If-None-Match"] = health["etag"]
        if health.get("last_modified_hdr"):
            headers["If-Modified-Since"] = health["last_modified_hdr"]
    url = source_url(src)
    try:
        if src.get("type") == "gdelt":
            # GDELT pide no más de una petición cada 5 segundos.
            with _gdelt_lock:
                wait = 5.5 - (time.monotonic() - _gdelt_last[0])
                if wait > 0:
                    time.sleep(wait)
                r = client.get(url, headers=headers)
                if r.status_code == 429:
                    time.sleep(20)
                    r = client.get(url, headers=headers)
                _gdelt_last[0] = time.monotonic()
        else:
            r = client.get(url, headers=headers)
        if r.status_code == 304:
            res.not_modified = True
        else:
            r.raise_for_status()
            if src.get("type") == "gdelt":
                try:
                    payload = r.json()
                except ValueError as exc:  # GDELT responde texto plano ante errores de consulta
                    raise ValueError(f"GDELT: {r.text[:200]}") from exc
                res.items = _parse_gdelt(payload, src)
            else:
                res.items = _parse_feed(r.content, src)
            res.etag = r.headers.get("ETag")
            res.last_modified = r.headers.get("Last-Modified")
    except Exception as exc:  # noqa: BLE001 — cualquier fallo de una fuente no debe detener el resto
        res.error = f"{type(exc).__name__}: {exc}"[:500]
        log.warning("Fuente %s falló: %s", src["id"], res.error)
    res.elapsed = round(time.monotonic() - t0, 2)
    return res


def fetch_all(sources: list[dict], health: dict[str, dict], workers: int = 8,
              client: httpx.Client | None = None) -> list[FetchResult]:
    own = client is None
    client = client or make_client()
    try:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = [pool.submit(fetch_source, client, s, health.get(s["id"])) for s in sources if s.get("enabled", True)]
            return [f.result() for f in futures]
    finally:
        if own:
            client.close()
