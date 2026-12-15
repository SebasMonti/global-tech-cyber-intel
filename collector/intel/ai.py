"""Análisis con IA: traducción, resumen, clasificación y factores de importancia.

Principios anti-alucinación:
  1. El modelo solo recibe el texto de las fuentes y se le exige no usar nada más.
  2. Todo campo desconocido debe ser null; nunca se rellena por suposición.
  3. Verificación posterior ("grounding"): los CVE, el grupo atacante y la
     organización afectada que devuelva la IA deben aparecer literalmente en el
     texto de las fuentes. Si no aparecen, se descartan y se marca la historia.
"""
from __future__ import annotations

import json
import logging
import re
import time
import unicodedata
from dataclasses import dataclass
from datetime import date, datetime

import httpx

from .config import (ATTACK_TYPES, CYBER_CATEGORIES, STATUSES, TECH_CATEGORIES, VERIFICATIONS, AIProvider)
from .normalize import extract_cves

log = logging.getLogger(__name__)


RETRY_WAITS = (8, 25)


class ProviderUnavailable(Exception):
    pass


@dataclass
class StoryInput:
    id: int
    module: str
    titles: list[str]
    excerpts: list[str]
    sources: list[tuple[str, int]]   # (nombre, tier)
    published: str | None
    cves: list[str]


SYSTEM_PROMPT = """Eres un analista senior de inteligencia tecnológica y ciberseguridad. Escribes en español neutro, claro y preciso.

REGLAS ESTRICTAS (incumplirlas invalida tu respuesta):
- Usa ÚNICAMENTE la información de los textos de las fuentes proporcionadas. No uses conocimiento externo para añadir hechos, cifras, nombres o fechas.
- Si un dato no aparece en las fuentes, devuelve null. Nunca adivines ni completes por suposición.
- No presentes especulaciones como hechos. Si las fuentes dicen "presuntamente", "afirma el grupo", "según la banda", refleja esa incertidumbre.
- threat_actor: solo si una fuente lo atribuye explícitamente. En actor_attribution indica quién lo atribuye (p. ej. "Mandiant", "el propio grupo (no verificado)").
- status: "Confirmado" si la organización afectada o una autoridad lo confirma; "En investigación" si se está investigando; "Mitigado" si ya se corrigió/contuvo; "Sin información suficiente" en otro caso.
- verification: "confirmado" (confirmación oficial), "reportado" (medios fiables lo informan sin confirmación oficial), "no_verificado" (solo afirmación del atacante o rumor).
- incident_date: fecha del incidente (YYYY-MM-DD) SOLO si el texto la indica; no uses la fecha de publicación.
- is_old_event: true si la noticia trata de un hecho antiguo que se vuelve a publicar sin novedades.
- Los factores van de 0 a 10 y miden: global_impact (alcance mundial), severity (gravedad), affected_scale (usuarios/organizaciones afectadas), org_prominence (importancia de la empresa u organismo), novelty (novedad real de la información), tech_relevance (relevancia para el sector tecnológico).
- summary_es: 2 a 4 frases que expliquen qué ocurrió, por qué es importante y cómo podría afectar al sector. Sin relleno ni frases genéricas.
- Responde SOLO con JSON válido, sin texto adicional."""


def _schema_hint(module: str) -> str:
    cats = TECH_CATEGORIES if module == "tech" else CYBER_CATEGORIES
    base = {
        "id": "<id recibido>",
        "title_es": "titular en español, fiel a la fuente, completo y de 60 caracteres como máximo",
        "summary_es": "resumen",
        "category": "una de: " + " | ".join(cats),
        "tags": ["3-6 etiquetas cortas en minúsculas"],
        "region": "región/país principal o null",
        "factors": {k: "0-10" for k in ["global_impact", "severity", "affected_scale", "org_prominence", "novelty", "tech_relevance"]},
        "is_old_event": False,
    }
    if module == "cyber":
        base.update({
            "affected_org": "organización afectada o null",
            "country": "país afectado o null",
            "attack_type": "una de: " + " | ".join(ATTACK_TYPES),
            "threat_actor": "grupo atacante o null",
            "actor_attribution": "quién lo atribuye o null",
            "incident_date": "YYYY-MM-DD o null",
            "impact": "impacto conocido (1 frase) o null",
            "status": " | ".join(STATUSES),
            "verification": " | ".join(VERIFICATIONS),
        })
    return json.dumps({"items": [base]}, ensure_ascii=False)


def build_messages(module: str, stories: list[StoryInput]) -> list[dict]:
    blocks = []
    for s in stories:
        lines = [f"### id={s.id}"]
        if s.published:
            lines.append(f"Publicado: {s.published}")
        lines.append("Fuentes: " + ", ".join(f"{n} (nivel {t})" for n, t in s.sources[:6]))
        for i, t in enumerate(s.titles[:4]):
            lines.append(f"Título {i + 1}: {t}")
        for i, e in enumerate(s.excerpts[:3]):
            if e:
                lines.append(f"Extracto {i + 1}: {e[:700]}")
        if s.cves:
            lines.append("CVE mencionados: " + ", ".join(s.cves[:10]))
        blocks.append("\n".join(lines))
    module_name = "noticias tecnológicas" if module == "tech" else "noticias de ciberseguridad"
    user = (
        f"Analiza estas {len(stories)} {module_name}. Devuelve un objeto JSON con la clave \"items\" "
        f"(un elemento por id, mismo orden). Formato:\n{_schema_hint(module)}\n\n" + "\n\n".join(blocks)
    )
    return [{"role": "system", "content": SYSTEM_PROMPT}, {"role": "user", "content": user}]


def _extract_json(text: str) -> dict:
    text = text.strip()
    text = re.sub(r"^```(?:json)?\s*|\s*```$", "", text)
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        start, end = text.find("{"), text.rfind("}")
        if start >= 0 and end > start:
            return json.loads(text[start : end + 1])
        raise


class AIClient:
    """Cadena de proveedores compatibles con OpenAI con conmutación por error."""

    def __init__(self, providers: list[AIProvider], client: httpx.Client | None = None, timeout: float = 90.0):
        self.providers = list(providers)
        self.exhausted: set[str] = set()
        self.client = client or httpx.Client(timeout=timeout)
        self.calls = 0
        self._last_call: dict[str, float] = {}
        self.errors: list[str] = []

    @property
    def available(self) -> bool:
        return any(p.name not in self.exhausted for p in self.providers)

    def _call(self, p: AIProvider, messages: list[dict]) -> str:
        body = {"model": p.model, "messages": messages, "temperature": 0.1}
        if p.json_mode:
            body["response_format"] = {"type": "json_object"}
        headers = {"Authorization": f"Bearer {p.api_key}", "Content-Type": "application/json"}
        if p.name == "openrouter":
            headers["X-Title"] = "Global Tech & Cyber Intelligence Dashboard"
        wait = p.min_interval - (time.monotonic() - self._last_call.get(p.name, float("-inf")))
        if wait > 0:
            time.sleep(wait)
        r = self.client.post(f"{p.base_url.rstrip('/')}/chat/completions", json=body, headers=headers)
        self._last_call[p.name] = time.monotonic()
        self.calls += 1
        if r.status_code == 400 and p.json_mode and "response_format" in r.text:
            p.json_mode = False
            return self._call(p, messages)
        if r.status_code in (401, 403, 404, 429) or r.status_code >= 500:
            raise ProviderUnavailable(f"{p.name} HTTP {r.status_code}: {r.text[:200]}")
        r.raise_for_status()
        data = r.json()
        return data["choices"][0]["message"]["content"] or ""

    def complete_json(self, messages: list[dict]) -> tuple[dict, str]:
        last_err = "sin proveedores de IA configurados"
        for p in self.providers:
            if p.name in self.exhausted:
                continue
            for attempt in range(3):
                try:
                    content = self._call(p, messages)
                    return _extract_json(content), f"{p.name}:{p.model}"
                except ProviderUnavailable as exc:
                    last_err = str(exc)
                    if re.search(r"HTTP (429|5\d\d)", last_err) and attempt < 2:
                        time.sleep(RETRY_WAITS[attempt])  # límite por minuto o saturación temporal
                        continue
                    self.exhausted.add(p.name)
                    break
                except (httpx.HTTPError, ValueError, KeyError, json.JSONDecodeError) as exc:
                    last_err = f"{p.name}: {type(exc).__name__}: {exc}"[:300]
                    if attempt == 0:
                        continue
                    break
            self.errors.append(last_err)
        raise ProviderUnavailable(last_err)


# ---------------------------------------------------------------------------
# Validación y verificación contra las fuentes
# ---------------------------------------------------------------------------

def _fold(s: str) -> str:
    s = unicodedata.normalize("NFKD", s.lower())
    return "".join(c for c in s if not unicodedata.combining(c))


def _grounded(value: str | None, corpus: str) -> bool:
    if not value:
        return False
    v = _fold(value).strip(" .\"'")
    if len(v) < 2:
        return False
    if v in corpus:
        return True
    # Acepta coincidencia de la parte principal (p. ej. "Salt Typhoon" vs "Salt Typhoon group")
    words = [w for w in re.split(r"[^a-z0-9]+", v) if len(w) > 2]
    return bool(words) and all(w in corpus for w in words[:3])


def _clip(v, n: int) -> str | None:
    if v is None:
        return None
    v = str(v).strip()
    if not v or v.lower() in {"null", "none", "n/a", "desconocido", "unknown", "no disponible"}:
        return None
    return v[:n]


def _pick(value, allowed: list[str], default: str | None) -> str | None:
    if not value:
        return default
    for a in allowed:
        if str(value).strip().lower() == a.lower():
            return a
    return default


def validate_item(module: str, raw: dict, story: StoryInput) -> tuple[dict, list[str]]:
    """Normaliza la salida de la IA y aplica verificación contra las fuentes."""
    flags: list[str] = []
    corpus = _fold(" ".join(story.titles + story.excerpts))
    out: dict = {
        "title_es": _clip(raw.get("title_es"), 300),
        "summary_es": _clip(raw.get("summary_es"), 1500),
        "category": _pick(raw.get("category"), TECH_CATEGORIES if module == "tech" else CYBER_CATEGORIES,
                          "Otra tecnología" if module == "tech" else "Other security news"),
        "tags": [str(t).strip().lower()[:40] for t in (raw.get("tags") or []) if str(t).strip()][:8],
        "region": _clip(raw.get("region"), 80),
        "factors": raw.get("factors") or {},
        "is_old_event": bool(raw.get("is_old_event")),
    }
    if module == "cyber":
        actor = _clip(raw.get("threat_actor"), 120)
        if actor and not _grounded(actor, corpus):
            flags.append("atribucion_descartada")
            actor = None
        org = _clip(raw.get("affected_org"), 160)
        if org and not _grounded(org, corpus):
            flags.append("organizacion_no_verificada")
            org = None
        inc = _clip(raw.get("incident_date"), 10)
        inc_date = None
        if inc:
            try:
                inc_date = date.fromisoformat(inc)
                if inc_date > date.today():
                    inc_date = None
            except ValueError:
                inc_date = None
        verification = _pick(raw.get("verification"), VERIFICATIONS, "reportado")
        out.update({
            "affected_org": org,
            "country": _clip(raw.get("country"), 80),
            "attack_type": _pick(raw.get("attack_type"), ATTACK_TYPES, None),
            "threat_actor": actor,
            "actor_attribution": _clip(raw.get("actor_attribution"), 160) if actor else None,
            "incident_date": inc_date,
            "impact": _clip(raw.get("impact"), 400),
            "status": _pick(raw.get("status"), STATUSES, "Sin información suficiente"),
            "verification": verification,
        })
        if verification == "no_verificado":
            flags.append("afirmacion_no_verificada")
    # Los CVE nunca salen de la IA: solo los que aparecen literalmente en las fuentes.
    out["cves"] = extract_cves(" ".join(story.titles + story.excerpts))
    if not out["title_es"] or not out["summary_es"]:
        flags.append("respuesta_ia_incompleta")
    return out, flags


def analyze_batch(ai: AIClient, module: str, stories: list[StoryInput]) -> tuple[dict[int, tuple[dict, list[str]]], str]:
    data, model = ai.complete_json(build_messages(module, stories))
    items = data.get("items") if isinstance(data, dict) else None
    if not isinstance(items, list):
        raise ProviderUnavailable("respuesta sin 'items'")
    by_id = {s.id: s for s in stories}
    results: dict[int, tuple[dict, list[str]]] = {}
    for i, raw in enumerate(items):
        if not isinstance(raw, dict):
            continue
        sid = raw.get("id")
        try:
            sid = int(sid)
        except (TypeError, ValueError):
            sid = stories[i].id if i < len(stories) else None
        if sid in by_id and sid not in results:
            results[sid] = validate_item(module, raw, by_id[sid])
    return results, model


def translate_vulns(ai: AIClient, vulns: list[tuple[str, str]]) -> dict[str, str]:
    """Traduce descripciones oficiales de CVE (sin añadir información)."""
    if not vulns:
        return {}
    payload = "\n".join(f"{cid}: {desc[:900]}" for cid, desc in vulns)
    messages = [
        {"role": "system", "content": "Traduce al español técnico, fiel y sin añadir ni quitar información. Responde solo JSON."},
        {"role": "user", "content": 'Devuelve {"items":[{"id":"CVE-…","es":"traducción"}]} para:\n' + payload},
    ]
    data, _ = ai.complete_json(messages)
    out = {}
    for it in data.get("items", []) if isinstance(data, dict) else []:
        if isinstance(it, dict) and it.get("id") and it.get("es"):
            out[str(it["id"]).upper()] = str(it["es"])[:2000]
    return out


def iso(dt: datetime | None) -> str | None:
    return dt.isoformat(timespec="minutes") if dt else None
