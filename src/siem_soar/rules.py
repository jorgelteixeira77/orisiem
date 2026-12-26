"""Motor de regras estilo Sigma (implementação original).

Formato YAML aceito (subconjunto próprio, documentado no relatório):

    id: auth-falha-001
    title: Falha de autenticação
    level: medium            # informational|low|medium|high|critical
    logsource: {product: windows, service: security}
    detection:
      selection:
        event.action: logon
        event.outcome: failure
      filter:
        user.name|endswith: $
      condition: selection and not filter
    tags: [attack.credential_access, attack.t1110]

Modificadores de campo: contains, startswith, endswith, re, in,
gt, gte, lt, lte, exists, cidr. Sem modificador: igualdade
(case-insensitive p/ texto, com curingas ``*`` e ``?``).
Valor em lista = OR. Vários campos numa seleção = AND.
Seleção em lista de mapas = OR de ANDs.
Condição: nomes de seleções com and/or/not/parênteses e
``1 of sel_*`` / ``all of sel_*`` / ``1 of them`` / ``all of them``.
"""
from __future__ import annotations

import fnmatch
import ipaddress
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

import yaml

from .models import Alert, Event


class RuleError(ValueError):
    """Erro de validação, matching ou condição de regra."""


# ---------------------------------------------------------------- matching
def _as_text(value: Any) -> str:
    """Converte valor em texto para comparação (None vira string vazia)."""
    return "" if value is None else str(value)


def match_value(actual: Any, expected: Any, modifier: str | None) -> bool:
    """Compara valor do evento com o esperado conforme o modificador (eq/contains/re/in/cidr etc.); lista é OR."""
    if modifier == "exists":
        return (actual is not None) == bool(expected)
    if actual is None:
        return False
    if isinstance(expected, list) and modifier != "in":
        return any(match_value(actual, item, modifier) for item in expected)
    if modifier in (None, "eq"):
        if isinstance(expected, str) and ("*" in expected or "?" in expected):
            return fnmatch.fnmatchcase(_as_text(actual).lower(), expected.lower())
        # bool antes de número: em Python bool é subclasse de int (True == 1)
        if isinstance(expected, bool) or isinstance(actual, bool):
            return actual is expected or _as_text(actual).lower() == _as_text(expected).lower()
        if isinstance(expected, (int, float)) and isinstance(actual, (int, float)):
            return float(actual) == float(expected)
        return _as_text(actual).lower() == _as_text(expected).lower()
    if modifier == "contains":
        return _as_text(expected).lower() in _as_text(actual).lower()
    if modifier == "startswith":
        return _as_text(actual).lower().startswith(_as_text(expected).lower())
    if modifier == "endswith":
        return _as_text(actual).lower().endswith(_as_text(expected).lower())
    if modifier == "re":
        return re.search(str(expected), _as_text(actual), re.IGNORECASE) is not None
    if modifier == "in":
        options = expected if isinstance(expected, list) else [expected]
        return any(match_value(actual, opt, None) for opt in options)
    if modifier in ("gt", "gte", "lt", "lte"):
        try:
            a, b = float(actual), float(expected)  # type: ignore[arg-type]
        except (TypeError, ValueError):
            return False
        return {"gt": a > b, "gte": a >= b, "lt": a < b, "lte": a <= b}[modifier]
    if modifier == "cidr":
        try:
            return ipaddress.ip_address(_as_text(actual)) in ipaddress.ip_network(
                str(expected), strict=False
            )
        except ValueError:
            return False
    raise RuleError(f"modificador desconhecido: {modifier!r}")


def match_selection(event: Event, selection: Any) -> bool:
    """Avalia uma seleção contra o evento: campos em AND, lista de mapas em OR."""
    if isinstance(selection, list):  # OR de mapas
        return any(match_selection(event, item) for item in selection)
    if not isinstance(selection, dict):
        raise RuleError(f"seleção inválida: {selection!r}")
    for spec, expected in selection.items():
        parts = str(spec).split("|")
        field_name, modifiers = parts[0], parts[1:]
        if len(modifiers) > 1:
            raise RuleError(f"apenas 1 modificador suportado: {spec!r}")
        if not match_value(event.get(field_name), expected, modifiers[0] if modifiers else None):
            return False
    return True


# ---------------------------------------------------------------- condição
_TOKEN = re.compile(r"\(|\)|[A-Za-z0-9_*.\-]+")


def eval_condition(condition: str, results: dict[str, bool]) -> bool:
    """Avalia a condição sem eval(): parser recursivo próprio."""
    tokens = _TOKEN.findall(condition or "")
    if not tokens:
        raise RuleError("condição vazia")
    pos = 0

    def peek() -> str | None:
        """Próximo token da condição, sem consumir (None no fim)."""
        return tokens[pos] if pos < len(tokens) else None

    def take() -> str:
        """Consome e devolve o próximo token da condição."""
        nonlocal pos
        tok = tokens[pos]
        pos += 1
        return tok

    def parse_or() -> bool:
        """Parseia expressões ligadas por or (menor precedência)."""
        value = parse_and()
        while (peek() or "").lower() == "or":
            take()
            value = parse_and() or value
        return value

    def parse_and() -> bool:
        """Parseia expressões ligadas por and."""
        value = parse_not()
        while (peek() or "").lower() == "and":
            take()
            value = parse_not() and value
        return value

    def parse_not() -> bool:
        """Parseia not opcional seguido de átomo."""
        if (peek() or "").lower() == "not":
            take()
            return not parse_not()
        return parse_atom()

    def parse_atom() -> bool:
        """Parseia átomo: parênteses, 1/all of ... ou nome de seleção."""
        tok = peek()
        if tok is None:
            raise RuleError(f"condição incompleta: {condition!r}")
        if tok == "(":
            take()
            value = parse_or()
            if peek() != ")":
                raise RuleError(f"parêntese não fechado: {condition!r}")
            take()
            return value
        low = tok.lower()
        if low in ("1", "all"):  # 1 of sel_* | all of them
            take()
            if (peek() or "").lower() != "of":
                raise RuleError(f"esperado 'of' em: {condition!r}")
            take()
            pattern = take() if peek() else ""
            names = (
                list(results)
                if pattern.lower() == "them"
                else [n for n in results if fnmatch.fnmatchcase(n, pattern)]
            )
            if not names:
                raise RuleError(f"nenhuma seleção casa com {pattern!r}")
            hits = [results[n] for n in names]
            return any(hits) if low == "1" else all(hits)
        take()
        if tok not in results:
            raise RuleError(f"seleção desconhecida na condição: {tok!r}")
        return results[tok]

    value = parse_or()
    if pos != len(tokens):
        raise RuleError(f"tokens excedentes na condição: {condition!r}")
    return value


# ---------------------------------------------------------------- regra
@dataclass
class Rule:
    """Regra de detecção estilo Sigma ou de correlação, com logsource, seleções e tags."""
    id: str
    title: str
    level: str = "medium"
    description: str = ""
    logsource: dict[str, Any] = field(default_factory=dict)
    detection: dict[str, Any] = field(default_factory=dict)
    tags: list[str] = field(default_factory=list)
    correlation: dict[str, Any] | None = None
    falsepositives: list[str] = field(default_factory=list)
    raw: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Rule":
        """Valida e constrói Rule de dict YAML (exige id/title e condition, salvo correlação)."""
        if not isinstance(data, dict) or "id" not in data or "title" not in data:
            raise RuleError(f"regra sem id/title: {str(data)[:120]}")
        detection = data.get("detection") or {}
        if not data.get("correlation") and "condition" not in detection:
            raise RuleError(f"regra {data['id']}: detection.condition ausente")
        return cls(
            id=str(data["id"]),
            title=str(data["title"]),
            level=str(data.get("level", "medium")).lower(),
            description=str(data.get("description", "")),
            logsource=data.get("logsource") or {},
            detection=detection,
            tags=list(data.get("tags") or []),
            correlation=data.get("correlation"),
            falsepositives=list(data.get("falsepositives") or []),
            raw=data,
        )

    @property
    def is_correlation(self) -> bool:
        """True se a regra é de correlação temporal (tem bloco correlation)."""
        return bool(self.correlation)

    def matches_logsource(self, event: Event) -> bool:
        """True se os campos de logsource presentes no evento casam com os da regra."""
        for key, expected in self.logsource.items():
            actual = event.get(f"logsource.{key}") or event.get(key)
            if actual is not None and not match_value(actual, expected, None):
                return False
        return True

    def match(self, event: Event) -> bool:
        """True se o evento casa com logsource e com a condição das seleções (correlação nunca casa direto)."""
        if self.is_correlation or not self.matches_logsource(event):
            return False
        selections = {
            name: match_selection(event, sel)
            for name, sel in self.detection.items()
            if name != "condition"
        }
        return eval_condition(str(self.detection["condition"]), selections)

    def alert_for(self, event: Event) -> Alert:
        """Monta o Alert de detecção da regra para o evento, com contexto básico."""
        return Alert(
            rule_id=self.id,
            title=self.title,
            severity=self.level,
            event_ids=[event.id],
            tags=list(self.tags),
            description=self.description,
            context={
                "user.name": event.get("user.name"),
                "source.ip": event.get("source.ip"),
                "host.name": event.get("host.name"),
                "event.action": event.get("event.action"),
            },
            created_at=event.timestamp,
        )


def load_rules(paths: Iterable[str | Path]) -> list[Rule]:
    """Carrega regras YAML de arquivos/diretórios, recusando id duplicado e ignorando formatos legados."""
    rules: list[Rule] = []
    seen: set[str] = set()
    for path in paths:
        p = Path(path)
        files = sorted(p.rglob("*.y*ml")) if p.is_dir() else [p]
        for file in files:
            try:
                docs = list(yaml.safe_load_all(file.read_text(encoding="utf-8")))
            except yaml.YAMLError as exc:
                raise RuleError(f"{file}: YAML inválido: {exc}") from exc
            for doc in docs:
                if not doc:
                    continue
                # ignora arquivos legados de outro formato (sem id/detection)
                if not isinstance(doc, dict) or "id" not in doc:
                    continue
                rule = Rule.from_dict(doc)
                if rule.id in seen:
                    raise RuleError(f"id de regra duplicado: {rule.id} ({file})")
                seen.add(rule.id)
                rules.append(rule)
    return rules
