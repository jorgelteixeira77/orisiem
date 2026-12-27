# Changelog

Todas as mudanças relevantes do ORI SIEM são documentadas aqui.

## [1.0.8] - 2026-12-27

Backend ClickHouse.

### Adicionado

- `orisiem/backends.py`: `ClickHouseBackend` (HTTP/JSON via urllib, sem
  dependência externa) — `INSERT ... FORMAT JSONEachRow` e
  `SELECT ... WHERE tenant_id = {tenant:String} ... ORDER BY ts DESC LIMIT n`.
  Tenant como parâmetro (não interpolado), nome de tabela validado como
  identificador, credenciais de `ORI_CH_USER`/`ORI_CH_PASSWORD`.
- `tests/test_clickhouse.py`: 10 testes offline (recusa http/tabela inválida,
  INSERT, SELECT com param_tenant, escape de tenant, resposta vazia/inválida,
  falha de transporte, credenciais do ambiente, protocolo, BackedStore).
- `docs/BACKENDS.md` atualizado com as duas tabelas de operação.

## [1.0.7] - 2026-12-27

Execução persistente de playbooks.

### Adicionado

- `orisiem/executions.py`: `ExecutionStore` (SQLite: `id`, `tenant_id`,
  `playbook_id`, `alert_id`, `status`, `current_step`, `context`, `trail`,
  `approved`) e `PersistentRunner` (`start`, `approve`, `_advance`).
  `approve` retoma a execução do passo aprovado e preserva a trilha.
- `tests/test_executions.py`: 10 testes offline.
- `docs/EXECUCOES.md`.

## [1.0.6] - 2026-12-27

Qualidade vira portão de verdade.

### Alterado

- `.github/workflows/ci.yml`: removido `continue-on-error` dos três passos do job
  de qualidade (ruff, bandit, cobertura) — passam a **bloquear** o merge.
- `coverage report --fail-under=80` e `[tool.coverage.report] fail_under = 80`.

### Medição que justificou os portões (run 52021733471)

- `ruff check orisiem tests`: **All checks passed!**
- `bandit -q -r orisiem -ll`: sem achados
- `unittest discover`: **111 testes, OK**
- cobertura: **83%** total

## [1.0.5] - 2026-12-26

Qualidade estática e cobertura.

### Corrigido

- `pyproject.toml`: `per-file-ignores` no ruff com motivo escrito (S310, B008,
  S105, S101 em `tests/*`).
- `.github/workflows/ci.yml`: step de ruff passa a usar a config do pyproject.

### Adicionado

- `tests/test_pipeline.py` (12 testes) e `tests/test_cli.py` (3 testes).

## [1.0.4] - 2026-12-26

Correção de segurança/robustez em `check_public_https`.

### Corrigido

- `orisiem/net.py`: `check_public_https` recusava **qualquer hostname**.
  Agora distingue IP literal de nome: IP é checado direto; nome é
  resolvido por DNS e recusado se algum endereço for interno.
- Parâmetro `resolve` em `check_public_https` e `resolve_dns` em `OpenSearchBackend`.
- `is_ip_literal` novo em `orisiem/net.py`.

## [1.0.3] - 2026-12-26

Backend de eventos para retenção externa.

### Adicionado

- `orisiem/backends.py`: `EventBackend`, `OpenSearchBackend` e `BackedStore`.
- `tests/test_backends.py` e `docs/BACKENDS.md`.

### Corrigido

- `tests/test_feeds.py`: `test_nvd_invalido` passa a usar JSON malformado.

## [1.0.2] - 2026-12-26

Conectores de feed e priorização de vulnerabilidades.

### Adicionado

- `orisiem/feeds.py` (KEV, EPSS, NVD, OSV, MISP, STIX), `orisiem/vulns.py`
  (`VulnStore`), `orisiem/net.py`, `tests/test_feeds.py`, `docs/FEEDS.md`.

## [1.0.1] - 2026-12-26

Endurecimento e correções após a auditoria do CI.

### Corrigido

- `match_value`: lista no valor atual combina por OR em qualquer operador.
- `parse_timestamp`: syslog RFC 3164 sem ano recebe o ano corrente.
- `tests/test_api.py`: import do `TestClient` protegido (exige `httpx2`).
- `Runner.run`: parâmetros aninhados com `render_deep`; `retries` usado;
  `ActionRegistry.dry_run` aplicado.
- `pyproject.toml`: licença PEP 639 (`license = "Apache-2.0"`).

### Adicionado

- `orisiem/actions.py`, `orisiem/ratelimit.py`, `playbooks/resposta-bruteforce.yml`.

## [1.0.0] - 2026-12-26

Reescrita completa do núcleo. O pacote `siem_soar` foi substituído por `orisiem`.

## [0.4.0] - 2026-12-25

- Ingestão universal, normalização ECS/OCSF-like, centro de comando SOC/NOC,
  módulo CTI offline, conectores mock, scoring de vulnerabilidade e SOAR.

## [0.1.0] - 2026-12-25

- MVP inicial SIEM+SOAR original.
