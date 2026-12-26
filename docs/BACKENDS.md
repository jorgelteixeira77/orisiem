# Backends de eventos

O núcleo guarda eventos em memória, em janela por tenant (`max_events`).
Para retenção maior, um backend externo implementa o protocolo
`EventBackend` e o `BackedStore` delega a ele apenas os eventos — casos,
alertas e auditoria continuam no `Store` (SQLite + memória).

## Protocolo

```python
class EventBackend(Protocol):
    def add_event(self, event: Event) -> None: ...
    def events(self, tenant_id: str, limit: int = 100) -> list[dict]: ...
```

O formato devolvido por `events` é o mesmo do `Store`:

```python
{"id": str, "timestamp": str (ISO), "source": str, "fields": dict}
```

## OpenSearch

`OpenSearchBackend` fala REST com o OpenSearch usando só a biblioteca padrão
(`urllib`) — nenhuma dependência extra.

```python
from orisiem.backends import BackedStore, OpenSearchBackend

backend = OpenSearchBackend(
    "https://os.exemplo.invalid",   # HTTPS público por padrão
    index_prefix="ori-events",
    allow_private=False,            # True só para cluster local
    resolve_dns=True,               # resolve o host e recusa IP interno
)
store = BackedStore(path="ori.sqlite", backend=backend)
```

| Operação | Requisição |
|---|---|
| `add_event` | `POST {url}/{prefix}-{tenant}/_doc` com documento JSON |
| `events` | `POST {url}/{prefix}-{tenant}/_search` com `size`, `sort` por `@timestamp` desc e `term` em `tenant_id` |

O índice do tenant é sanitizado (só minúsculas, dígitos, `-` e `_`).

## Segurança

- Por padrão a URL precisa ser **HTTPS pública**: mesma validação anti-SSRF
  do restante do núcleo (`check_public_https`).
- O host pode ser **IP literal** (recusado se interno/loopback) ou **nome**
  (resolvido por DNS; recusado se algum endereço resolvido for interno).
- `allow_private=True` aceita `http://` e host interno, para cluster local.
  Use só quando a URL for configuração confiável do operador.
- `resolve_dns=False` pula a resolução DNS (testes offline).
- Redirecionamento não é seguido (`NoRedirect`).
- Falha de transporte ou resposta inválida viram `ConnectorError`.

## Testes

```bash
python -m unittest tests.test_backends -v
```

Os testes injetam um transporte falso e usam `resolve_dns=False`:
nenhuma conexão de rede é aberta.

## Próximos backends

- ClickHouse (coluna, alto volume) — mesma interface `EventBackend`.
- S3/Parquet para camada fria.
