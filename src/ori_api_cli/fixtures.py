"""Fixtures sintéticas do ORI SIEM API/CLI — nenhum dado real.

IPs de documentação RFC 5737 (192.0.2.0/24, 198.51.100.0/24,
203.0.113.0/24), domínios ``.invalid``, usuário/host inventados e
relógio fixo. Cada função devolve cópia nova: mutar o retorno não
contamina a próxima chamada. Servem aos testes e a demonstrações
locais; nunca aponte a CLI para feed real a partir daqui.
"""
from __future__ import annotations

import copy
from datetime import datetime, timezone
from typing import Any

__all__ = [
    "AGORA_FIXTURE", "alerta_sem_match_sintetico", "alerta_sintetico",
    "iocs_csv_sinteticos", "iocs_json_sinteticos",
]

AGORA_FIXTURE = datetime(2026, 12, 25, 21, 0, tzinfo=timezone.utc)

_IOCS_JSON: list[dict[str, Any]] = [
    {"type": "ipv4", "value": "203.0.113.10", "confidence": 90,
     "source": "feed-sintetico-a", "tags": ["c2", "bruteforce"]},
    {"type": "domain", "value": "malicious.example.invalid",
     "confidence": 0.85, "source": "feed-sintetico-a",
     "tags": ["phishing"]},
    # Mesmo IP em outro feed: exercita dedupe/fusão e corroboração.
    {"type": "ipv4", "value": "203.0.113.10", "confidence": 80,
     "source": "feed-sintetico-b", "tags": ["scan"]},
    {"type": "sha256", "confidence": 95, "source": "feed-sintetico-b",
     "value": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
     "tags": ["malware"]},
]

_IOCS_CSV = (
    "type,value,confidence,source,tags\n"
    "ipv4,198.51.100.7,88,feed-sintetico-a,c2;reverse-shell\n"
    "domain,*.evil.example.invalid,70,feed-sintetico-b,phishing\n"
    "email,phish@evil.example.invalid,75,feed-sintetico-b,phishing\n"
)

_ALERTA: dict[str, Any] = {
    "id": "al-sintetico-1",
    "rule_id": "AUTH-001",
    "title": "Logon suspeito (fixture sintética)",
    "severity": "high",
    "created_at": "2026-12-25T21:00:00Z",
    "tags": ["auth"],
    "context": {
        "source.ip": "203.0.113.10",
        "dns.question.name": "login.malicious.example.invalid",
        "user.name": "alice-sintetica",
        "host.name": "srv-sintetico-01",
        "event.outcome": "success",
    },
}

_ALERTA_SEM_MATCH: dict[str, Any] = {
    "id": "al-sintetico-2",
    "rule_id": "AUTH-002",
    "title": "Logon comum (fixture sintética)",
    "severity": "low",
    "created_at": "2026-12-25T21:05:00Z",
    "context": {
        "source.ip": "192.0.2.20",
        "user.name": "bob-sintetico",
        "host.name": "ws-sintetica-01",
        "event.outcome": "failure",
    },
}


def iocs_json_sinteticos() -> list[dict[str, Any]]:
    """Registros de IOC p/ importar como JSON (4 registros, 3 distintos)."""
    return copy.deepcopy(_IOCS_JSON)


def iocs_csv_sinteticos() -> str:
    """Texto CSV de IOCs (3 registros, feeds sintéticos A e B)."""
    return _IOCS_CSV


def alerta_sintetico() -> dict[str, Any]:
    """Alerta ``high`` que casa com o IP e o domínio das fixtures."""
    return copy.deepcopy(_ALERTA)


def alerta_sem_match_sintetico() -> dict[str, Any]:
    """Alerta ``low`` sem nenhum IOC conhecido."""
    return copy.deepcopy(_ALERTA_SEM_MATCH)
