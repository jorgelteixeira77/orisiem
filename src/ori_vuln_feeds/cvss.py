"""Calculadora CVSS v3.0/v3.1 (fórmula pública do FIRST, implementação original).

Necessária porque OSV/GitHub às vezes trazem só o vetor, sem o score.
Vetores v2/v4 não são calculados aqui — devolvem ``None`` (dado ausente,
nunca chute). Sem rede.
"""
from __future__ import annotations

import math

from .models import VulnFeedError

_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}
_REQUIRED = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")


def parse_cvss_vector(vector: str) -> dict[str, str]:
    """``CVSS:3.1/AV:N/AC:L/...`` → dict de métricas. Erro se malformado."""
    text = str(vector or "").strip()
    parts = text.split("/")
    if not parts or not parts[0].upper().startswith("CVSS:"):
        raise VulnFeedError(f"vetor CVSS inválido: {vector!r}")
    metrics: dict[str, str] = {"version": parts[0].split(":", 1)[1]}
    for part in parts[1:]:
        key, sep, value = part.partition(":")
        if not sep or not key or not value:
            raise VulnFeedError(f"vetor CVSS inválido: {vector!r}")
        metrics[key.upper()] = value.upper()
    return metrics


def _round_up(value: float) -> float:
    """Round-up de 1 casa do CVSS v3.1 (apêndice A da especificação)."""
    int_input = int(round(value * 100_000))
    if int_input % 10_000 == 0:
        return int_input / 100_000.0
    return (math.floor(int_input / 10_000) + 1) / 10.0


def cvss_v3_base_score(vector: str | None) -> float | None:
    """Score base 0–10 de um vetor v3.0/v3.1; ``None`` p/ outra versão.

    Levanta :class:`VulnFeedError` se o vetor v3 estiver malformado.
    """
    if not vector:
        return None
    metrics = parse_cvss_vector(vector)
    if metrics["version"] not in ("3.0", "3.1"):
        return None
    missing = [k for k in _REQUIRED if k not in metrics]
    if missing:
        raise VulnFeedError(f"vetor CVSS sem métricas {missing}: {vector!r}")
    try:
        scope_changed = metrics["S"] == "C"
        if metrics["S"] not in ("U", "C"):
            raise KeyError(metrics["S"])
        pr = (_PR_CHANGED if scope_changed else _PR_UNCHANGED)[metrics["PR"]]
        exploitability = 8.22 * _AV[metrics["AV"]] * _AC[metrics["AC"]] * \
            pr * _UI[metrics["UI"]]
        isc_base = 1.0 - (1 - _CIA[metrics["C"]]) * (1 - _CIA[metrics["I"]]) * \
            (1 - _CIA[metrics["A"]])
        if scope_changed:
            isc = 7.52 * (isc_base - 0.029) - 3.25 * (isc_base - 0.02) ** 15
            impact = isc
        else:
            isc = 6.42 * isc_base
            impact = isc
    except KeyError as exc:
        raise VulnFeedError(f"valor de métrica CVSS inválido: {vector!r}") from exc
    if impact <= 0:
        return 0.0
    if scope_changed:
        return _round_up(min(1.08 * (impact + exploitability), 10.0))
    return _round_up(min(impact + exploitability, 10.0))
