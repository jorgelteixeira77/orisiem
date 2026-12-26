"""Correlação temporal sobre acertos de regras de detecção.

Tipos suportados (campo ``correlation.type`` da regra YAML):
- ``event_count``: N acertos das regras listadas na janela.
- ``value_count``: N valores distintos de ``correlation.field``.
- ``temporal_ordered``: acertos na ordem de ``correlation.rules``.

Exemplo:
    id: corr-bruteforce
    title: Força bruta de autenticação
    level: high
    correlation:
      type: event_count
      rules: [auth-falha-001]
      group_by: [user.name, source.ip]
      timespan: 5m
      threshold: {gte: 5}
"""
from __future__ import annotations

import re
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import timedelta
from typing import Any

from .models import Alert, Event
from .rules import Rule, RuleError

_SPAN = re.compile(r"^(\d+)\s*([smhd])$")


def parse_timespan(value: Any) -> timedelta:
    """Converte duração (número = segundos, ou 30s/5m/1h/1d) em timedelta; inválida levanta RuleError."""
    if isinstance(value, (int, float)):
        return timedelta(seconds=float(value))
    m = _SPAN.match(str(value).strip().lower())
    if not m:
        raise RuleError(f"timespan inválido: {value!r} (use 30s, 5m, 1h, 1d)")
    amount, unit = int(m.group(1)), m.group(2)
    return timedelta(seconds=amount * {"s": 1, "m": 60, "h": 3600, "d": 86400}[unit])


@dataclass
class _Hit:
    """Acerto de regra de detecção guardado na janela de correlação."""
    rule_id: str
    event: Event


class Correlator:
    """Janela deslizante por (regra de correlação, chave de grupo).

    Após disparar, entra em cooldown de 1 janela para o mesmo grupo,
    evitando tempestade de alertas duplicados.
    """

    def __init__(self, rules: list[Rule]):
        """Separa as regras de correlação, valida cada uma e prepara buffers e cooldowns por grupo."""
        self.rules = [r for r in rules if r.is_correlation]
        self._buffers: dict[tuple[str, tuple], deque[_Hit]] = defaultdict(deque)
        self._cooldown_until: dict[tuple[str, tuple], Any] = {}
        for rule in self.rules:
            self._validate(rule)

    @staticmethod
    def _validate(rule: Rule) -> None:
        """Valida tipo, regras, timespan e field (value_count) da correlação; erro levanta RuleError."""
        corr = rule.correlation or {}
        if corr.get("type") not in ("event_count", "value_count", "temporal_ordered"):
            raise RuleError(f"{rule.id}: correlation.type inválido: {corr.get('type')!r}")
        if not corr.get("rules"):
            raise RuleError(f"{rule.id}: correlation.rules vazio")
        parse_timespan(corr.get("timespan", "5m"))
        if corr["type"] == "value_count" and not corr.get("field"):
            raise RuleError(f"{rule.id}: value_count exige correlation.field")

    def feed(self, rule_id: str, event: Event) -> list[Alert]:
        """Registra o acerto nas janelas dos grupos afetados e devolve os alertas de correlação disparados."""
        alerts: list[Alert] = []
        for rule in self.rules:
            corr = rule.correlation or {}
            if rule_id not in corr["rules"]:
                continue
            group_by = list(corr.get("group_by") or [])
            key_values = tuple(event.get(name) for name in group_by)
            buf_key = (rule.id, key_values)
            window = parse_timespan(corr.get("timespan", "5m"))
            buf = self._buffers[buf_key]
            buf.append(_Hit(rule_id, event))
            cutoff = event.timestamp - window
            while buf and buf[0].event.timestamp < cutoff:
                buf.popleft()
            if event.timestamp < self._cooldown_until.get(buf_key, event.timestamp):
                continue
            if self._threshold_met(rule, list(buf)):
                alerts.append(self._make_alert(rule, list(buf), group_by, key_values))
                self._cooldown_until[buf_key] = event.timestamp + window
                buf.clear()
        return alerts

    def _threshold_met(self, rule: Rule, hits: list[_Hit]) -> bool:
        """Diz se os acertos da janela atingem o limiar (contagem, valores distintos ou ordem temporal)."""
        corr = rule.correlation or {}
        threshold = corr.get("threshold") or {}
        limit = int(threshold.get("gte", threshold.get("gt", 0)) or 0)
        if "gt" in threshold:
            limit = int(threshold["gt"]) + 1
        kind = corr["type"]
        if kind == "event_count":
            return len(hits) >= max(limit, 1)
        if kind == "value_count":
            distinct = {h.event.get(corr["field"]) for h in hits} - {None}
            return len(distinct) >= max(limit, 1)
        # temporal_ordered: subsequência na ordem declarada
        wanted = list(corr["rules"])
        idx = 0
        for hit in hits:
            if idx < len(wanted) and hit.rule_id == wanted[idx]:
                idx += 1
        return idx == len(wanted)

    @staticmethod
    def _make_alert(rule: Rule, hits: list[_Hit], group_by: list[str], key_values: tuple) -> Alert:
        """Monta o Alert de correlação com contagem, janela, grupo e valores distintos no contexto."""
        corr = rule.correlation or {}
        last = hits[-1].event
        context: dict[str, Any] = {
            "count": len(hits),
            "timespan": str(corr.get("timespan", "5m")),
            "first_seen": hits[0].event.timestamp.isoformat(),
            "last_seen": last.timestamp.isoformat(),
            "user.name": last.get("user.name"),
            "source.ip": last.get("source.ip"),
            "host.name": last.get("host.name"),
        }
        if corr.get("field"):
            context["distinct_values"] = sorted(
                {str(h.event.get(corr["field"])) for h in hits if h.event.get(corr["field"]) is not None}
            )
        return Alert(
            rule_id=rule.id,
            title=rule.title,
            severity=rule.level,
            event_ids=[h.event.id for h in hits],
            group_key=dict(zip(group_by, key_values)),
            tags=list(rule.tags),
            description=rule.description,
            context=context,
            created_at=last.timestamp,
            kind="correlation",
        )
