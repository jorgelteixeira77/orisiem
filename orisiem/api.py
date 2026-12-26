"""API HTTP opcional (extra `api`): FastAPI + RBAC por chave de API."""
from __future__ import annotations

from typing import Any

from .pipeline import Pipeline
from .ratelimit import FixedWindowLimiter
from .store import Store
from .tenancy import Principal, lookup

try:  # pragma: no cover - dependencia opcional
    from fastapi import Depends, FastAPI, Header, HTTPException, Query
    from pydantic import BaseModel, Field
    _HAS_FASTAPI = True
except ImportError:  # pragma: no cover
    _HAS_FASTAPI = False


if _HAS_FASTAPI:  # pragma: no cover - exercitado em tests/test_api.py

    class IngestBody(BaseModel):
        """Corpo do POST /v1/ingest."""
        records: list[str | dict[str, Any]] = Field(min_length=1, max_length=5000)

    class CaseBody(BaseModel):
        """Corpo do POST /v1/cases."""
        title: str = Field(min_length=3, max_length=300)
        severity: str = "medium"
        alert_ids: list[str] = Field(default_factory=list)
        assignee: str | None = None

    class CasePatch(BaseModel):
        """Corpo do PATCH /v1/cases/{id}."""
        status: str | None = None
        assignee: str | None = None
        note: str | None = None

    def create_app(pipeline: Pipeline, store: Store,
                   principals: dict[str, Principal],
                   rate_limit_per_minute: int = 0) -> "FastAPI":
        """Monta a aplicacao com as rotas do nucleo.

        `rate_limit_per_minute` > 0 ativa limite por chave (janela fixa de 60 s)
        e responde 429 quando excedido.
        """
        app = FastAPI(title="ORI SIEM", version="1.0.1")
        limiter = FixedWindowLimiter(rate_limit_per_minute) if rate_limit_per_minute > 0 else None

        def current(x_api_key: str = Header(..., alias="X-API-Key")) -> Principal:
            principal = lookup(principals, x_api_key)
            if principal is None:
                raise HTTPException(status_code=401, detail="chave de API invalida")
            if limiter is not None and not limiter.allow(x_api_key):
                raise HTTPException(status_code=429, detail="limite de requisicoes excedido")
            return principal

        def require(principal: Principal, permission: str) -> None:
            if not principal.can(permission):
                raise HTTPException(status_code=403, detail="permissao insuficiente")

        @app.get("/healthz")
        def healthz() -> dict[str, str]:
            return {"status": "ok", "service": "orisiem"}

        @app.post("/v1/ingest")
        def ingest(body: IngestBody, p: Principal = Depends(current)) -> dict[str, Any]:
            require(p, "ingest")
            return pipeline.ingest(p.tenant_id, body.records)

        @app.get("/v1/events")
        def events(limit: int = Query(100, ge=1, le=1000),
                   p: Principal = Depends(current)) -> dict[str, Any]:
            require(p, "read")
            return {"items": store.events(p.tenant_id, limit)}

        @app.get("/v1/alerts")
        def alerts(limit: int = Query(100, ge=1, le=1000),
                   p: Principal = Depends(current)) -> dict[str, Any]:
            require(p, "read")
            return {"items": store.alerts(p.tenant_id, limit)}

        @app.get("/v1/cases")
        def list_cases(limit: int = Query(100, ge=1, le=1000),
                       p: Principal = Depends(current)) -> dict[str, Any]:
            require(p, "read")
            return {"items": store.list_cases(p.tenant_id, limit)}

        @app.post("/v1/cases")
        def create_case(body: CaseBody, p: Principal = Depends(current)) -> dict[str, Any]:
            require(p, "case:write")
            case = store.create_case(p.tenant_id, body.title, body.severity,
                                     body.alert_ids, body.assignee)
            store.audit(p.tenant_id, p.subject, "case.create", case["id"])
            return case

        @app.get("/v1/cases/{case_id}")
        def get_case(case_id: str, p: Principal = Depends(current)) -> dict[str, Any]:
            require(p, "read")
            case = store.get_case(p.tenant_id, case_id)
            if not case:
                raise HTTPException(status_code=404, detail="caso nao encontrado")
            return case

        @app.patch("/v1/cases/{case_id}")
        def patch_case(case_id: str, body: CasePatch,
                       p: Principal = Depends(current)) -> dict[str, Any]:
            require(p, "case:write")
            case = store.update_case(p.tenant_id, case_id, body.status,
                                     body.assignee, body.note)
            if not case:
                raise HTTPException(status_code=404, detail="caso nao encontrado")
            store.audit(p.tenant_id, p.subject, "case.update", case_id)
            return case

        return app

else:  # pragma: no cover

    def create_app(*_args: Any, **_kwargs: Any) -> Any:
        """Falha explicita quando o extra `api` nao esta instalado."""
        raise RuntimeError("instale o extra 'api': pip install 'orisiem[api]'")
