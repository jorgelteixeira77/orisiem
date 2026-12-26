"""Backends de armazenamento de eventos.

O nucleo guarda eventos em memoria (janela por tenant). Para retencao
maior, um backend externo implementa o protocolo :class:`EventBackend` e
e :class:`BackedStore` delega a ele apenas a parte de eventos — casos,
alertas e auditoria continuam no Store (SQLite + memoria).

O :class:`OpenSearchBackend` fala REST com o OpenSearch usando apenas a
biblioteca padrao (urllib), sem dependencia externa. Por padrao exige
HTTPS publico; para um cluster local, use ``allow_private=True``.
"""
from __future__ import annotations

import json
import re
import urllib.request
from typing import Any, Callable, Protocol, runtime_checkable

from .errors import ConnectorError
from .models import Event
from .net import NoRedirect, check_public_https
from .store import Store


@runtime_checkable
class EventBackend(Protocol):
    """Protocolo de backend de eventos (duck typing)."""

    def add_event(self, event: Event) -> None:  # pragma: no cover - protocolo
        """Persiste um evento."""
        ...

    def events(self, tenant_id: str, limit: int = 100) -> list[dict[str, Any]]:  # pragma: no cover
        """Lista os eventos recentes do tenant, mais novos primeiro."""
        ...


Transport = Callable[[str, bytes, dict[str, str], float], bytes]


def _default_transport(url: str, body: bytes, headers: dict[str, str], timeout: float) -> bytes:
    """POST HTTPS usando urllib, sem seguir redirecionamento."""
    request = urllib.request.Request(url, data=body, headers=headers, method="POST")
    opener = urllib.request.build_opener(NoRedirect)
    with opener.open(request, timeout=timeout) as resp:  # noqa: S310
        return resp.read()


class OpenSearchBackend:
    """Backend de eventos em OpenSearch via REST (JSON sobre HTTP).

    Cada evento vai como documento JSON para o indice
    ``{index_prefix}-{tenant}`` e as consultas usam ``_search`` ordenado
    por ``@timestamp`` desc. O tenant do indice e sanitizado (so
    minusculas, digitos, hifen e sublinhado).
    """

    def __init__(self, url: str, index_prefix: str = "ori-events",
                 timeout: float = 10.0, allow_private: bool = False,
                 transport: Transport | None = None,
                 resolve_dns: bool = True) -> None:
        """Valida a URL e configura o transporte.

        Por padrao exige HTTPS publico e resolve o DNS (`resolve_dns=True`).
        `allow_private=True` aceita http:// e host interno (cluster local);
        `resolve_dns=False` pula a resolucao (testes offline).
        """
        if allow_private:
            if not str(url).startswith(("https://", "http://")):
                raise ConnectorError("URL do OpenSearch precisa comecar com http(s)://")
        else:
            check_public_https(str(url), resolve=resolve_dns)
        self.url = str(url).rstrip("/")
        self.index_prefix = index_prefix
        self.timeout = float(timeout)
        self._transport: Transport = transport or _default_transport

    def _index(self, tenant_id: str) -> str:
        """Nome do indice do tenant, sanitizado."""
        safe = re.sub(r"[^a-z0-9_\-]", "_", str(tenant_id).lower()) or "default"
        return f"{self.index_prefix}-{safe}"

    def _call(self, url: str, body: bytes) -> bytes:
        """Executa o POST e traduz falhas em ConnectorError."""
        try:
            return self._transport(url, body, {"Content-Type": "application/json"},
                                   self.timeout)
        except ConnectorError:
            raise
        except Exception as exc:  # noqa: BLE001
            raise ConnectorError(f"falha no OpenSearch: {exc}") from exc

    def add_event(self, event: Event) -> None:
        """Indexa o evento no indice do tenant."""
        body = json.dumps({
            "@timestamp": event.timestamp.isoformat(),
            "tenant_id": event.tenant_id,
            "source": event.source,
            "id": event.id,
            "raw_ref": event.raw_ref,
            "fields": dict(event.fields),
        }, default=str).encode("utf-8")
        self._call(f"{self.url}/{self._index(event.tenant_id)}/_doc", body)

    def events(self, tenant_id: str, limit: int = 100) -> list[dict[str, Any]]:
        """Consulta os eventos recentes do tenant e devolve no formato do Store."""
        body = json.dumps({
            "size": max(1, int(limit)),
            "sort": [{"@timestamp": {"order": "desc"}}],
            "query": {"term": {"tenant_id": tenant_id}},
        }).encode("utf-8")
        raw = self._call(f"{self.url}/{self._index(tenant_id)}/_search", body)
        try:
            data = json.loads(raw.decode("utf-8") if isinstance(raw, bytes) else raw)
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise ConnectorError(f"resposta invalida do OpenSearch: {exc}") from exc
        hits = (data.get("hits") or {}).get("hits") or []
        out: list[dict[str, Any]] = []
        for hit in hits:
            src = (hit or {}).get("_source") or {}
            out.append({
                "id": src.get("id", ""),
                "timestamp": src.get("@timestamp", ""),
                "source": src.get("source", ""),
                "fields": src.get("fields", {}),
            })
        return out


class BackedStore(Store):
    """Store com backend de eventos externo (ex.: OpenSearch).

    Casos, alertas e auditoria continuam no Store; apenas ``add_event`` e
    ``events`` sao delegados ao backend quando informado.
    """

    def __init__(self, path: str = ":memory:", backend: EventBackend | None = None,
                 max_alerts: int = 5000) -> None:
        """Cria o Store e guarda o backend opcional de eventos."""
        super().__init__(path=path, max_alerts=max_alerts)
        self.backend = backend

    def add_event(self, event: Event) -> None:
        """Delega ao backend quando presente; senao usa a janela em memoria."""
        if self.backend is not None:
            self.backend.add_event(event)
            return
        super().add_event(event)

    def events(self, tenant_id: str, limit: int = 100) -> list[dict[str, Any]]:
        """Consulta no backend quando presente; senao usa a janela em memoria."""
        if self.backend is not None:
            return self.backend.events(tenant_id, limit)
        return super().events(tenant_id, limit)
