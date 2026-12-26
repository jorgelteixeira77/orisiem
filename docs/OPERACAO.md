# Operação

## Requisitos

- Python 3.11, 3.12 ou 3.13
- `PyYAML` (única dependência do núcleo)
- FastAPI/uvicorn opcionais para a API

## Instalação

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pip install -e ".[api]"   # opcional
```

## Comandos

| Comando | O que faz |
|---|---|
| `python -m orisiem demo` | Roda o pipeline com 3 eventos sintéticos e imprime resumo |
| `python -m orisiem rules rules` | Valida regras YAML do diretório |
| `python -m orisiem ingest arquivo.jsonl --tenant t1` | Ingere arquivo e mostra resumo |
| `python -m unittest discover -s tests -v` | Suíte de testes |
| `orisiem ...` | Mesmo comando, via entry point instalado |

## Testes

| Arquivo | Cobre |
|---|---|
| `tests/test_core.py` | Parsers, operadores, condição, regras, correlação, risco, dedup, store, tenancy, CTI, SOAR |
| `tests/test_api.py` | Healthz, chave inválida, ingest + isolamento, viewer sem permissão |

A suíte da API é pulada automaticamente quando o extra `api` não está instalado.

## CI

`.github/workflows/ci.yml` roda em `push` e `pull_request` para `main`:

| Job | Etapas |
|---|---|
| `testes` | Matriz 3.11/3.12/3.13, `compileall`, `orisiem rules`, `unittest` |
| `qualidade` | ruff, bandit, cobertura (fase 1, não bloqueante) |
| `dashboard` | `node --check` e varredura de CDN/rede externa |

## Backup e retenção

- Casos e auditoria: arquivo SQLite (`Store("ori.sqlite")`), com WAL ligado.
- Backup: copiar o arquivo com o processo parado, ou `sqlite3 .backup`.
- Eventos e alertas são voláteis (memória) — retenção longa exige adaptador.

## Métricas recomendadas

| Categoria | Métrica |
|---|---|
| Ingestão | recebidos, parseados, quarentena, latência p95 |
| Detecção | alertas por regra, taxa de falso positivo |
| Resposta | MTTA, MTTR, SLA cumprido |
| Qualidade | regra que nunca dispara, regra que dispara sempre |

## Roadmap

| Fase | Entrega |
|---|---|
| Curto prazo | Conectores de feed (MISP, KEV, EPSS, NVD) para `IndicatorStore` |
| Curto prazo | Persistência de eventos em OpenSearch/ClickHouse |
| Médio prazo | Playbooks YAML com executor persistente |
| Médio prazo | UI conectada à API (o dashboard atual é estático) |
| Longo prazo | Multi-tenant dedicado, OIDC/SAML, exportação de evidência |

## Troubleshooting

| Sintoma | Causa provável | Ação |
|---|---|---|
| `RuleError: detection.condition ausente` | Regra sem condição | Adicionar `condition` |
| `RuleError: id de regra duplicado` | Mesmo `id` em dois arquivos | Renomear |
| `RuleError: operador desconhecido` | Modificador fora da allowlist | Ver `docs/REGRAS.md` |
| `RuntimeError: instale o extra 'api'` | FastAPI ausente | `pip install -e ".[api]"` |
| API devolve 401 | Chave fora de `ORI_API_KEYS` | Conferir a spec |
