"""Puntuación de importancia 0-100.

Combina factores que evalúa la IA (0-10 cada uno) con factores deterministas
que la IA no puede inventar: credibilidad de las fuentes y número de fuentes
independientes que confirman el acontecimiento.
"""
from __future__ import annotations

AI_FACTORS = ["global_impact", "severity", "affected_scale", "org_prominence", "novelty", "tech_relevance"]

WEIGHTS = {
    "tech": {
        "global_impact": 0.18, "severity": 0.06, "affected_scale": 0.12, "org_prominence": 0.12,
        "novelty": 0.16, "tech_relevance": 0.18, "source_credibility": 0.10, "corroboration": 0.08,
    },
    "cyber": {
        "global_impact": 0.14, "severity": 0.20, "affected_scale": 0.15, "org_prominence": 0.10,
        "novelty": 0.10, "tech_relevance": 0.07, "source_credibility": 0.12, "corroboration": 0.12,
    },
}

LEVELS = [(85, "Crítica"), (70, "Alta"), (45, "Media"), (0, "Baja")]


def credibility_from_tiers(tiers: list[int], low_trust: bool = False) -> float:
    if not tiers:
        return 4.0
    best = min(tiers)
    base = {1: 10.0, 2: 8.0, 3: 5.5}.get(best, 4.0)
    if low_trust and best >= 3:
        base -= 2.5
    return base


def corroboration_from_domains(n: int) -> float:
    return {0: 0.0, 1: 2.0, 2: 5.0, 3: 7.0, 4: 8.5}.get(n, 10.0)


def level_for(score: int) -> str:
    for threshold, name in LEVELS:
        if score >= threshold:
            return name
    return "Baja"


def compute(module: str, factors: dict, tiers: list[int], n_domains: int, *,
            low_trust: bool = False, has_kev: bool = False, verification: str | None = None,
            republished: bool = False) -> tuple[int, str, dict]:
    w = WEIGHTS[module]
    vals: dict[str, float] = {}
    for f in AI_FACTORS:
        try:
            v = float(factors.get(f, 0) or 0)
        except (TypeError, ValueError):
            v = 0.0
        vals[f] = max(0.0, min(10.0, v))
    vals["source_credibility"] = credibility_from_tiers(tiers, low_trust)
    vals["corroboration"] = corroboration_from_domains(n_domains)
    raw = sum(vals[k] * w[k] for k in w) * 10
    adjustments = []
    if module == "cyber" and has_kev and raw < 75:
        adjustments.append("piso_kev_75")
        raw = 75
    if verification == "no_verificado" and raw > 80:
        adjustments.append("tope_no_verificado_80")
        raw = 80
    if republished:
        adjustments.append("posible_republicacion_-15")
        raw -= 15
    score = int(round(max(0, min(100, raw))))
    breakdown = {k: round(v, 1) for k, v in vals.items()}
    breakdown["weights"] = w
    breakdown["adjustments"] = adjustments
    return score, level_for(score), breakdown
