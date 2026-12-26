"""Playbooks SOAR em YAML: gatilho, passos, aprovação e trilha.

Formato:
    id: pb-bruteforce
    name: Resposta a força bruta
    trigger: {rule_ids: [corr-bruteforce], min_severity: high}
    steps:
      - id: enriquecer
        action: enrich.ip
        params: {ip: "{{ alert.context.source.ip }}"}
      - id: bloquear
        action: firewall.block_ip
        requires_approval: true
        when: "alert.severity in [high, critical]"
        on_error: stop        # stop | continue
        params: {ip: "{{ alert.context.source.ip }}", minutes: 60}

Template ``{{ caminho.pontilhado }}`` é resolvido por busca em
dicionário (sem eval). ``when`` aceita comparações simples ligadas
por ``and``: ``campo == valor``, ``!=``, ``>=``, ``in [a, b]``.
"""
from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

import yaml

from .models import Alert, severity_rank

_TEMPLATE = re.compile(r"\{\{\s*([\w.]+)\s*\}\}")
_WHEN = re.compile(r"^([\w.]+)\s*(==|!=|>=|<=|>|<|in)\s*(.+)$")


class PlaybookError(ValueError):
    """Erro de validação ou execução de playbook."""


def _lookup(context: dict[str, Any], dotted: str) -> Any:
    # chaves podem conter pontos (ex.: alert.context."source.ip"):
    # tenta o casamento mais longo a cada nível.
    """Busca caminho pontilhado em dicts aninhados, casando a chave mais longa a cada nível (chaves com pontos)."""
    node: Any = context
    parts = dotted.split(".")
    while parts:
        if not isinstance(node, dict):
            return None
        for size in range(len(parts), 0, -1):
            key = ".".join(parts[:size])
            if key in node:
                node, parts = node[key], parts[size:]
                break
        else:
            return None
    return node


def render(value: Any, context: dict[str, Any]) -> Any:
    """Resolve templates {{ caminho }} em valores/dicts/listas sem eval, preservando o tipo se for só o template."""
    if isinstance(value, dict):
        return {k: render(v, context) for k, v in value.items()}
    if isinstance(value, list):
        return [render(v, context) for v in value]
    if not isinstance(value, str):
        return value
    whole = _TEMPLATE.fullmatch(value.strip())
    if whole:  # preserva tipo (int, dict...) quando é só o template
        return _lookup(context, whole.group(1))
    return _TEMPLATE.sub(lambda m: str(_lookup(context, m.group(1)) or ""), value)


def eval_when(expression: str | None, context: dict[str, Any]) -> bool:
    """Avalia expressão when (comparações ligadas por and, severidade por rank); vazia é True."""
    if not expression:
        return True
    for clause in re.split(r"\s+and\s+", expression.strip()):
        m = _WHEN.match(clause.strip())
        if not m:
            raise PlaybookError(f"cláusula when inválida: {clause!r}")
        field_name, op, raw = m.groups()
        actual = _lookup(context, field_name)
        raw = raw.strip().strip("'\"")
        if op == "in":
            options = [o.strip().strip("'\"") for o in raw.strip("[]").split(",")]
            if str(actual) not in options:
                return False
        elif op in (">=", "<=", ">", "<"):
            try:
                a, b = float(actual), float(raw)  # type: ignore[arg-type]
            except (TypeError, ValueError):
                # compara severidades pelo rank quando não é número
                a, b = float(severity_rank(str(actual))), float(severity_rank(raw))
            if not {">=": a >= b, "<=": a <= b, ">": a > b, "<": a < b}[op]:
                return False
        elif op == "==":
            if str(actual).lower() != raw.lower():
                return False
        elif str(actual).lower() == raw.lower():  # !=
            return False
    return True


@dataclass
class Playbook:
    """Playbook SOAR: gatilho (regras/tags/severidade mínima) e passos ordenados."""
    id: str
    name: str
    trigger: dict[str, Any] = field(default_factory=dict)
    steps: list[dict[str, Any]] = field(default_factory=list)
    description: str = ""

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Playbook":
        """Valida e constrói Playbook de dict YAML (exige id, steps e action em cada passo)."""
        if not isinstance(data, dict) or "id" not in data or "steps" not in data:
            raise PlaybookError(f"playbook sem id/steps: {str(data)[:120]}")
        for step in data["steps"]:
            if not isinstance(step, dict) or "action" not in step:
                raise PlaybookError(f"{data['id']}: passo sem action: {step!r}")
        return cls(id=str(data["id"]), name=str(data.get("name", data["id"])),
                   trigger=data.get("trigger") or {}, steps=list(data["steps"]),
                   description=str(data.get("description", "")))

    def triggered_by(self, alert: Alert) -> bool:
        """True se o alerta casa com o gatilho (regra, tag ou severidade mínima definidos)."""
        rule_ids = self.trigger.get("rule_ids") or []
        if rule_ids and alert.rule_id not in rule_ids:
            return False
        tags = self.trigger.get("tags") or []
        if tags and not (set(tags) & set(alert.tags)):
            return False
        min_sev = self.trigger.get("min_severity")
        if min_sev and severity_rank(alert.severity) < severity_rank(str(min_sev)):
            return False
        return bool(rule_ids or tags or min_sev)


def load_playbooks(paths: Iterable[str | Path]) -> list[Playbook]:
    """Carrega playbooks YAML de arquivos/diretórios, ignorando documentos sem id/steps."""
    playbooks: list[Playbook] = []
    for path in paths:
        p = Path(path)
        files = sorted(p.rglob("*.y*ml")) if p.is_dir() else [p]
        for file in files:
            for doc in yaml.safe_load_all(file.read_text(encoding="utf-8")):
                if isinstance(doc, dict) and "id" in doc and "steps" in doc:
                    playbooks.append(Playbook.from_dict(doc))
    return playbooks


@dataclass
class Execution:
    """Resultado da execução de um playbook: status geral e trilha dos passos."""
    playbook_id: str
    alert_id: str
    status: str  # completed | paused_approval | failed | partial
    steps: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Serializa playbook, alerta, status e passos da execução."""
        return {"playbook_id": self.playbook_id, "alert_id": self.alert_id,
                "status": self.status, "steps": self.steps}


class PlaybookExecutor:
    """Executa playbooks passo a passo via registro de conectores, com aprovação e trilha."""
    def __init__(self, registry: dict[str, Any]):
        """Guarda o registro de conectores por nome de ação."""
        self.registry = registry

    def run(self, playbook: Playbook, alert: Alert,
            approved_steps: Iterable[str] = ()) -> Execution:
        """Roda os passos (when, aprovação, retries, on_error) e devolve a Execution com a trilha completa."""
        approved = set(approved_steps)
        context: dict[str, Any] = {"alert": alert.to_dict(), "steps": {}}
        execution = Execution(playbook.id, alert.id, "completed")
        for step in playbook.steps:
            step_id = str(step.get("id") or step["action"])
            record: dict[str, Any] = {"id": step_id, "action": step["action"]}
            try:
                if not eval_when(step.get("when"), context):
                    record["status"] = "skipped"
                    execution.steps.append(record)
                    continue
                if step.get("requires_approval") and step_id not in approved:
                    record["status"] = "awaiting_approval"
                    execution.steps.append(record)
                    execution.status = "paused_approval"
                    return execution
                connector = self.registry.get(step["action"])
                if connector is None:
                    raise PlaybookError(f"ação sem conector registrado: {step['action']}")
                params = render(step.get("params") or {}, context)
                if isinstance(params, dict):
                    params.setdefault("alert", context["alert"])
                result = self._with_retries(connector, params, int(step.get("retries", 0)))
                record.update({"status": "ok", "result": result})
                context["steps"][step_id] = result
            except Exception as exc:  # trilha completa, sem derrubar o motor
                record.update({"status": "error", "error": f"{type(exc).__name__}: {exc}"})
                execution.steps.append(record)
                if step.get("on_error", "stop") == "stop":
                    execution.status = "failed"
                    return execution
                execution.status = "partial"
                continue
            execution.steps.append(record)
        return execution

    @staticmethod
    def _with_retries(connector: Any, params: dict[str, Any], retries: int) -> Any:
        """Chama o conector repetindo em erro até o nº de retries, com espera curta crescente."""
        attempt = 0
        while True:
            try:
                return connector.run(params)
            except Exception:
                attempt += 1
                if attempt > retries:
                    raise
                time.sleep(min(0.1 * attempt, 1.0))
