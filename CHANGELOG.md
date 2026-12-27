# Changelog

Todas as mudanças relevantes do ORI SIEM são documentadas aqui.

## [1.0.10] - 2026-12-27

Bandit e Ruff limpos (portões bloqueantes).

### Corrigido

- `orisiem/backends.py`: `# nosec B608` com justificativa nas duas queries do
  `ClickHouseBackend` — o identificador de tabela vem de `_SAFE_IDENT` (validado
  no `__init__`), `LIMIT` é `int` e o tenant vai como parâmetro
  (`{tenant:String}` + `param_tenant`). Nenhum valor externo entra na query.

### Medição

- `ruff check orisiem tests`: All checks passed
- `bandit -q -r orisiem -ll`: 0 achados após o nosec justificado
- `unittest discover`: 180 testes

## [1.0.9] - 2026-12-27

Correção dos achados de ruff no backend ClickHouse.

### Corrigido

- `orisiem/backends.py`: parâmetro `password_env` renomeado para `key_env`
  (S107 — o valor do parâmetro é o *nome* da variável de ambiente, não o segredo).
- `pyproject.toml`: `S608` adicionado ao `per-file-ignores` de `backends.py` com
  justificativa.

## [1.0.8] - 2026-12-27

Backend ClickHouse.

### Adicionado

- `orisiem/backends.py`: `ClickHouseBackend` (HTTP/JSON via urllib).
- `tests/test_clickhouse.py`: 10 testes offline.
- `docs/BACKENDS.md` atualizado.

## [1.0.7] - 2026-12-27

Execução persistente de playbooks.

### Adicionado

- `orisiem/executions.py`: `ExecutionStore` e `PersistentRunner`.
- `tests/test_executions.py` (10 testes) e `docs/EXECUCOES.md`.

## [1.0.6] - 2026-12-27

Qualidade vira portão de verdade.

### Alterado

- `.github/workflows/ci.yml`: `continue-on-error` removido de ruff, bandit e
  cobertura — passam a bloquear o merge.
- `coverage report --fail-under=80` e `fail_under = 80` no pyproject.

## [1.0.5] - 2026-12-26

Qualidade estática e cobertura.

### Corrigido

- `pyproject.toml`: `per-file-ignores` com motivo escrito.
- CI: step de ruff passa a usar a config do pyproject.

### Adicionado

- `tests/test_pipeline.py` (12) e `tests/test_cli.py` (3).

## [1.0.4] - 2026-12-26

Correção de segurança/robustez em `check_public_https`.

### Corrigido

- `orisiem/net.py`: distingue IP literal de nome; nome é resolvido por DNS e
  recusado se algum endereço for interno. `resolve` e `resolve_dns` novos.

## [1.0.3] - 2026-12-26

Backend de eventos para retenção externa.

### Adicionado

- `orisiem/backends.py`: `EventBackend`, `OpenSearchBackend`, `BackedStore`.
- `tests/test_backends.py` e `docs/BACKENDS.md`.

## [1.0.2] - 2026-12-26

Conectores de feed e priorização de vulnerabilidades.

### Adicionado

- `orisiem/feeds.py` (KEV, EPSS, NVD, OSV, MISP, STIX), `orisiem/vulns.py`,
  `orisiem/net.py`, `tests/test_feeds.py`, `docs/FEEDS.md`.

## [1.0.1] - 2026-12-26

Endurecimento e correções após a auditoria do CI.

### Corrigido

- `match_value`: lista no valor atual combina por OR em qualquer operador.
- `parse_timestamp`: syslog RFC 3164 sem ano recebe o ano corrente.
- `tests/test_api.py`: import do `TestClient` protegido (exige `httpx2`).
- `Runner.run`: `render_deep`, `retries` e `ActionRegistry.dry_run` aplicados.
- `pyproject.toml`: licença PEP 639.

## [1.0.0] - 2026-12-26

Reescrita completa do núcleo (`siem_soar` → `orisiem`).

## [0.4.0] - 2026-12-25

- Ingestão universal, normalização ECS/OCSF-like, centro de comando SOC/NOC,
  módulo CTI offline, conectores mock, scoring de vulnerabilidade e SOAR.

## [0.1.0] - 2026-12-25

- MVP inicial SIEM+SOAR original.
