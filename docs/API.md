# API

A API é opcional: `pip install -e ".[api]"`. Sem o extra, `create_app` levanta
`RuntimeError` com a instrução de instalação.

## Autenticação

Cabeçalho `X-API-Key`. A chave é comparada em tempo constante
(`hmac.compare_digest`) contra a lista carregada por `parse_api_keys`.

Formato da variável `ORI_API_KEYS`:

```
chave-admin-1:t1:admin;chave-viewer-1:t1:viewer;chave-coletor-1:t1:collector
```

Regras: chave com pelo menos 8 caracteres, papel existente, três partes
separadas por `:`. Chave inválida → `401`.

## Papéis

| Papel | Permissões |
|---|---|
| `admin` | `ingest`, `read`, `case:write`, `admin` |
| `analyst` | `read`, `case:write` |
| `viewer` | `read` |
| `collector` | `ingest` |

Permissão ausente → `403`.

## Endpoints

| Método | Rota | Permissão | Descrição |
|---|---|---|---|
| GET | `/healthz` | — | Saúde do serviço |
| POST | `/v1/ingest` | `ingest` | Ingere `records` (1–5000) do tenant da chave |
| GET | `/v1/events` | `read` | Eventos recentes do tenant (`limit` ≤ 1000) |
| GET | `/v1/alerts` | `read` | Alertas recentes do tenant |
| GET | `/v1/cases` | `read` | Lista casos do tenant |
| POST | `/v1/cases` | `case:write` | Cria caso (gera trilha de auditoria) |
| GET | `/v1/cases/{id}` | `read` | Detalhe do caso (404 se de outro tenant) |
| PATCH | `/v1/cases/{id}` | `case:write` | Atualiza status, responsável, nota |

## Exemplos

```bash
curl -s http://localhost:8000/healthz

curl -s -X POST http://localhost:8000/v1/ingest \
  -H "X-API-Key: chave-admin-1" -H "Content-Type: application/json" \
  -d '{"records":["{\"event\":{\"action\":\"logon\",\"outcome\":\"failure\"},\"user\":{\"name\":\"joao\"}}"]}'

curl -s http://localhost:8000/v1/alerts -H "X-API-Key: chave-admin-1"

curl -s -X POST http://localhost:8000/v1/cases -H "X-API-Key: chave-admin-1" \
  -H "Content-Type: application/json" -d '{"title":"Caso teste","severity":"high"}'
```

## Subir localmente

```python
from orisiem.api import create_app
from orisiem.detect.engine import Engine
from orisiem.detect.rule import load_rules
from orisiem.pipeline import Pipeline
from orisiem.store import Store
from orisiem.tenancy import parse_api_keys

store = Store("ori.sqlite")
app = create_app(
    Pipeline(Engine(load_rules(["rules"])), store),
    store,
    parse_api_keys("chave-admin-1:t1:admin"),
)
```

## Códigos de erro

| Código | Quando |
|---|---|
| 200 | Sucesso |
| 401 | Chave ausente ou desconhecida |
| 403 | Papel sem permissão |
| 404 | Caso inexistente ou de outro tenant |
| 422 | Corpo fora do schema (Pydantic) |

## Isolamento

O `tenant_id` vem **sempre** da chave de API. Nenhum campo do corpo o altera.
Toda consulta filtra por tenant no SQLite.
