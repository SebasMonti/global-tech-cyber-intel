"""Deduplicación y consolidación de noticias en historias.

Varios medios que cubren el mismo acontecimiento se agrupan en una sola
historia con varias fuentes. Criterios:
  * Misma URL canónica → mismo artículo (se descarta).
  * Títulos muy parecidos (similitud difusa sobre tokens significativos).
  * Comparten un CVE y los títulos tienen similitud moderada.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from rapidfuzz import fuzz

from .normalize import normalized_title


@dataclass
class ClusterRef:
    story_id: int | None
    title: str
    cves: list[str] = field(default_factory=list)
    norm: str = ""
    key: int = -1          # índice local para historias aún no guardadas

    def __post_init__(self):
        if not self.norm:
            self.norm = normalized_title(self.title)


def similarity(a: str, b: str) -> tuple[float, float]:
    return fuzz.token_set_ratio(a, b), fuzz.token_sort_ratio(a, b)


def is_same_event(a: ClusterRef, b_title: str, b_cves: list[str], b_norm: str | None = None) -> float:
    """Devuelve una puntuación > 0 si parecen el mismo acontecimiento (0 si no)."""
    b_norm = b_norm if b_norm is not None else normalized_title(b_title)
    if not a.norm or not b_norm:
        return 0.0
    tset, tsort = similarity(a.norm, b_norm)
    shared_cve = bool(set(a.cves) & set(b_cves))
    short = min(len(a.norm.split()), len(b_norm.split())) < 4
    if shared_cve and tset >= 55:
        return 90 + tset / 10
    if short:
        return tsort if tsort >= 90 else 0.0
    if tsort >= 80 or (tset >= 88 and tsort >= 62):
        return tsort
    return 0.0


def find_cluster(title: str, cves: list[str], refs: list[ClusterRef]) -> ClusterRef | None:
    norm = normalized_title(title)
    best, best_score = None, 0.0
    for ref in refs:
        s = is_same_event(ref, title, cves, norm)
        if s > best_score:
            best, best_score = ref, s
    return best
