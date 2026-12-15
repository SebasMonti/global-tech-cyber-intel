"""Normalización: URLs canónicas, limpieza de texto, fechas y extracción de CVE."""
from __future__ import annotations

import calendar
import hashlib
import html
import re
import unicodedata
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

CVE_RE = re.compile(r"\bCVE-(\d{4})-(\d{4,7})\b", re.IGNORECASE)
TAG_RE = re.compile(r"<[^>]+>")
WS_RE = re.compile(r"\s+")

TRACKING_PARAMS = {
    "fbclid", "gclid", "dclid", "mc_cid", "mc_eid", "ref", "ref_src", "cmpid", "ncid",
    "src", "source", "sr_share", "spm", "guccounter", "guce_referrer", "guce_referrer_sig",
    "taid", "_hsenc", "_hsmi", "mkt_tok", "rss", "feed", "itm_source", "itm_medium", "itm_campaign",
}

STOPWORDS = set(
    """a an the of to in on for and or with by from at as is are was were be been this that these those
    it its into over after before about new how why what who says say said report reports reported via
    vs amid more than up out now just has have had will can could may might not no your our their
    el la los las un una unos unas de del y o en por para con sin sobre al es son fue han ha se su sus
    que como más mas nuevo nueva""".split()
)


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def canonical_url(url: str) -> str:
    """URL canónica para deduplicar: sin parámetros de seguimiento, fragmentos ni 'www.'."""
    try:
        parts = urlsplit(url.strip())
    except ValueError:
        return url.strip()
    host = (parts.hostname or "").lower()
    if host.startswith("www."):
        host = host[4:]
    if host.startswith("amp."):
        host = host[4:]
    port = f":{parts.port}" if parts.port and parts.port not in (80, 443) else ""
    query = [
        (k, v)
        for k, v in parse_qsl(parts.query, keep_blank_values=False)
        if not k.lower().startswith("utm_") and k.lower() not in TRACKING_PARAMS
    ]
    query.sort()
    path = parts.path or "/"
    path = re.sub(r"/amp/?$", "/", path)
    if len(path) > 1 and path.endswith("/"):
        path = path[:-1]
    return urlunsplit(("https", host + port, path, urlencode(query), ""))


def domain_of(url: str) -> str:
    try:
        host = (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""
    return host[4:] if host.startswith("www.") else host


def domain_matches(domain: str, candidates) -> bool:
    domain = (domain or "").lower()
    return any(domain == c or domain.endswith("." + c) for c in candidates)


def clean_text(raw: str | None, limit: int | None = None) -> str:
    if not raw:
        return ""
    text = TAG_RE.sub(" ", raw)
    text = html.unescape(text)
    text = unicodedata.normalize("NFKC", text)
    text = WS_RE.sub(" ", text).strip()
    # Pies de página típicos de RSS que no aportan información.
    text = re.sub(r"The post .{0,200}? appeared first on .{0,120}?\.?$", "", text).strip()
    text = re.sub(r"\[(?:…|\.\.\.)\]\s*$", "…", text).strip()
    if limit and len(text) > limit:
        cut = text[:limit]
        if " " in cut[-40:]:
            cut = cut[: cut.rfind(" ")]
        text = cut.rstrip(" ,;:") + "…"
    return text


def extract_cves(*texts: str) -> list[str]:
    found: list[str] = []
    for t in texts:
        if not t:
            continue
        for m in CVE_RE.finditer(t):
            cve = f"CVE-{m.group(1)}-{m.group(2)}"
            if cve not in found:
                found.append(cve)
    return found


def struct_to_dt(st) -> datetime | None:
    if not st:
        return None
    try:
        return datetime.fromtimestamp(calendar.timegm(st), tz=timezone.utc)
    except (TypeError, ValueError, OverflowError):
        return None


def validate_date(published: datetime | None, now: datetime | None = None,
                  max_age_hours: int = 72) -> tuple[datetime, str | None]:
    """Devuelve (fecha_utilizable, bandera).

    - Sin fecha → se usa la hora de recolección y se marca 'fecha_incierta'.
    - Fecha en el futuro (> 1 h) → se recorta a 'ahora' y se marca 'fecha_futura'.
    - Fecha más antigua que la ventana → 'posible_republicacion' (noticia antigua reaparecida).
    """
    now = now or utcnow()
    if published is None:
        return now, "fecha_incierta"
    if published.tzinfo is None:
        published = published.replace(tzinfo=timezone.utc)
    if published > now + timedelta(hours=1):
        return now, "fecha_futura"
    if published < now - timedelta(hours=max_age_hours):
        return published, "posible_republicacion"
    return published, None


def title_tokens(title: str) -> list[str]:
    t = unicodedata.normalize("NFKD", title.lower())
    t = "".join(c for c in t if not unicodedata.combining(c))
    t = re.sub(r"[^a-z0-9\- ]+", " ", t)
    return [w for w in t.split() if len(w) > 1 and w not in STOPWORDS]


def normalized_title(title: str) -> str:
    return " ".join(title_tokens(title))


def fingerprint(title: str) -> str:
    toks = sorted(set(title_tokens(title)))[:14]
    return hashlib.sha1(" ".join(toks).encode()).hexdigest()[:20]


def next_run_at(now: datetime | None = None, minute: int = 17) -> datetime:
    now = now or utcnow()
    candidate = now.replace(minute=minute, second=0, microsecond=0)
    if candidate <= now:
        candidate += timedelta(hours=1)
    return candidate
