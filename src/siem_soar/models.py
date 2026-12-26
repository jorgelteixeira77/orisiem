"""Modelos centrais (código original, Apache-2.0 proposta).

Evento normalizado em campos planos com notação pontilhada
(ex.: ``source.ip``, ``user.name``), inspirado conceitualmente em
ECS/OCSF, sem copiar schemas proprietários.
"""
from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import Any

SEVERITIES = ["informational", "low", "medium", "high", "critical"]


def severity_rank(name: str) -> int:
    """Posição da severidade na escala (informational..critical); desconhecida vale low."""
    try:
        return SEVERITIES.index(str(name).lower())
    except ValueError:
        return 1  # low


def parse_timestamp(value: Any) -> datetime:
    """Converte datetime, epoch (s/ms) ou texto ISO em datetime com fuso; inválido/ausente vira agora (UTC)."""
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, (int, float)):  # epoch s ou ms
        ts = value / 1000.0 if value > 10_000_000_000 else float(value)
        return datetime.fromtimestamp(ts, tz=timezone.utc)
    if isinstance(value, str) and value.strip():
        text = value.strip().replace("Z", "+00:00")
        try:
            dt = datetime.fromisoformat(text)
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    return datetime.now(timezone.utc)


@dataclass
class Event:
    """Evento normalizado: campos planos pontilhados, timestamp, origem, id e registro bruto."""
    fields: dict[str, Any]
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    source: str = "unknown"
    id: str = field(default_factory=lambda: uuid.uuid4().hex[:16])
    raw: Any = None
    tenant_id: str = ""
    environment: str = ""

    @classmethod
    def from_dict(cls, data: dict[str, Any], source: str = "json") -> "Event":
        """Cria Event achatando o dict e extraindo o timestamp dos campos conhecidos."""
        fields = flatten(data)
        ts = parse_timestamp(
            fields.pop("@timestamp", None)
            or fields.pop("timestamp", None)
            or fields.pop("event.created", None)
        )
        return cls(fields=fields, timestamp=ts, source=source, raw=data)

    def get(self, name: str, default: Any = None) -> Any:
        """Lê campo pelo nome canônico, tolerando aliases comuns; ausente devolve o padrão."""
        if name in self.fields:
            return self.fields[name]
        # tolera aliases comuns sem exigir normalização prévia
        for alias in FIELD_ALIASES.get(name, ()):
            if alias in self.fields:
                return self.fields[alias]
        return default

    def fingerprint(self) -> str:
        """Hash curto e estável dos campos (JSON ordenado), para deduplicação."""
        blob = json.dumps(self.fields, sort_keys=True, default=str)
        return hashlib.sha256(blob.encode()).hexdigest()[:16]

    def to_dict(self) -> dict[str, Any]:
        """Serializa id, @timestamp ISO, origem e campos planos."""
        data = {
            "id": self.id,
            "@timestamp": self.timestamp.isoformat(),
            "source": self.source,
            **self.fields,
        }
        if self.tenant_id:
            data.update({"tenant_id": self.tenant_id,
                         "ori.tenant_id": self.tenant_id,
                         "environment": self.environment,
                         "ori.environment": self.environment})
        return data


FIELD_ALIASES: dict[str, tuple[str, ...]] = {
    "source.ip": ("src_ip", "src", "source_ip", "client.ip", "remote_ip"),
    "destination.ip": ("dst_ip", "dest_ip", "destination_ip"),
    "user.name": ("user", "username", "account", "actor.user.name"),
    "host.name": ("hostname", "host", "computer", "device.hostname"),
    "process.name": ("process", "image", "exe"),
    "process.command_line": ("command_line", "cmdline", "command"),
    "event.action": ("action", "activity", "event_type"),
    "event.outcome": ("outcome", "result", "status"),
    "message": ("msg", "log", "description"),
}


def flatten(data: Any, prefix: str = "") -> dict[str, Any]:
    """Achata dicts aninhados em chaves pontilhadas, preservando listas e escalares."""
    out: dict[str, Any] = {}
    if isinstance(data, dict):
        for key, value in data.items():
            name = f"{prefix}.{key}" if prefix else str(key)
            if isinstance(value, dict):
                out.update(flatten(value, name))
            else:
                out[name] = value
    elif prefix:
        out[prefix] = data
    return out


@dataclass
class Alert:
    """Alerta de detecção/correlação/CTI: regra, severidade, eventos, grupo, tags e contexto."""
    rule_id: str
    title: str
    severity: str
    event_ids: list[str]
    group_key: dict[str, Any] = field(default_factory=dict)
    tags: list[str] = field(default_factory=list)
    description: str = ""
    context: dict[str, Any] = field(default_factory=dict)
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    id: str = field(default_factory=lambda: "al-" + uuid.uuid4().hex[:12])
    kind: str = "detection"  # detection | correlation
    tenant_id: str = ""
    environment: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serializa o alerta com created_at em ISO."""
        data = asdict(self)
        data["created_at"] = self.created_at.isoformat()
        return data
