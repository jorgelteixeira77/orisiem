# Changelog

Todas as mudanças relevantes do ORI SIEM são documentadas aqui.

## [1.0.7] - 2026-12-27

Execução persistente de playbooks.

### Adicionado

- `orisiem/executions.py`: `ExecutionStore` (SQLite: `id`, `tenant_id`,
  `playbook_id`, `alert_id`, `status`, `current_step`, `context`, `trail`,
  `approved`) e `PersistentRunner` (`start`, `approve`, `_advance`).
  `approve` retoma a execução do passo aprovado e preserva a trilha.
- `tests/test_executions.py`: 10 testes offline (execução sem aprovação,
  pausa, retomada, passo/execução desconhecidos, isolamento por tenant,
  persistência em arquivo, retries, `on_error=stop`, listagem).
- `docs/EXECUCOES.md`.

## [1.0.6] - 2026-12-27

Qualidade vira portão de verdade.

### Alterado

- `.github/workflows/ci.yml`: removido `continue-on-error` dos três passos do job
  de qualidade. Com a última medição limpa (ruff 0 achados, bandit 0 em severidade
  média+, cobertura 83%), os três passam a **bloquear** o merge.
- `coverage report --fail-under=80` e `[tool.coverage.report] fail_under = 80`
  (piso com margem de 3 pontos sobre a medição atual).

### Medição que justificou os portões (run 52021733471)

- `ruff check orisiem tests`: **All checks passed!**
- `bandit -q -r orisiem -ll`: sem achados
- `unittest discover`: **111 testes, OK**
- cobertura: **83%** total (era 75% na 1.0.5); `pipeline.py` 100%, `cli.py` 96%,
  `vulns.py` 97%, `normalize.py` 93%

## [1.0.5] - 2026-12-26

Qualidade estática e cobertura.

### Corrigido

- `pyproject.toml`: `per-file-ignores` no ruff com motivo escrito — S310 em
  `net.py`/`actions.py`/`backends.py` (openers só após `check_public_https`),
  B008 em `api.py` (Depends é padrão FastAPI), S105 em `detect/condition.py`
  (variável léxica `token`, não segredo), S101 em `tests/*`.
- `.github/workflows/ci.yml`: step de ruff passa a usar a config do pyproject
  (`ruff check orisiem tests`), em vez de `--select` na linha de comando.

### Adicionado

- `tests/test_pipeline.py`: 12 testes de `Pipeline.ingest` (quarentena, alerta,
  caso automático, dedup, isolamento por tenant, dict, correlação em lote),
  `normalize` (aliases, outcome, inferência) e tempo/severidade.
- `tests/test_cli.py`: 3 testes de `demo`, `rules` e `ingest`.

## [1.0.4] - 2026-12-26

Correção de segurança/robustez em `check_public_https`.

### Corrigido

- `orisiem/net.py`: `check_public_https` recusava **qualquer hostname**
  (porque `is_internal_ip` devolve `True` para o que não é IP literal).
  Agora distingue IP literal de nome: IP é checado direto; nome é
  resolvido por DNS e recusado se algum endereço for interno.
- Novo parâmetro `resolve` (padrão `True`) em `check_public_https` e
  `resolve_dns` em `OpenSearchBackend` para testes offline.
- `is_ip_literal` novo em `orisiem/net.py`.
- `tests/test_backends.py`: usa `resolve_dns=False`; novos casos para
  localhost e IP interno recusados por padrão.
- `tests/test_feeds.py`: casos de hostname público aceito e localhost
  recusado em `check_public_https`.

## [1.0.3] - 2026-12-26

Backend de eventos para retenção externa.

### Adicionado

- `orisiem/backends.py`: protocolo `EventBackend`, `OpenSearchBackend` (REST via
  urllib, sem dependência externa; HTTPS público por padrão, `allow_private`
  para cluster local, sem redirect) e `BackedStore` (delega só os eventos).
- `tests/test_backends.py`: testes offline com transporte injetado.
- `docs/BACKENDS.md`.

### Corrigido

- `tests/test_feeds.py`: `test_nvd_invalido` usava `"[]"`, que o parser trata
  como JSON válido; passou a usar JSON malformado. Novos casos: lista vazia e
  CVE sem CVSS.

## [1.0.2] - 2026-12-26

Conectores de feed e priorização de vulnerabilidades.

### Adicionado

- `orisiem/feeds.py`: parsers offline para CISA KEV (JSON), FIRST EPSS (CSV),
  NVD 2.0 (JSON), OSV.dev (JSON), MISP (atributos JSON) e STIX 2.1 (bundle).
- `orisiem/vulns.py`: `VulnStore` consolida KEV, EPSS e NVD por CVE e prioriza
  com `exposure_score` (KEV vale 100; senão 100×EPSS; senão 0).
- `orisiem/net.py`: validação de destino público (`check_public_https`,
  `is_internal_ip`) e `fetch_text` (HTTPS público, sem redirect, backoff).
- `tests/test_feeds.py`: testes offline de parsers, rede e priorização.
- `docs/FEEDS.md`.

### Alterado

- `orisiem/actions.py`: passa a usar `orisiem/net.py` (mesma lógica, sem
  duplicação).

## [1.0.1] - 2026-12-26

Endurecimento e correções após a auditoria do CI e revisão de código.

### Corrigido

- `match_value`: lista no valor atual agora combina por OR em qualquer operador
  (inclusive `in`); antes `in` com lista no evento retornava False.
- `parse_timestamp`: syslog RFC 3164 sem ano recebe o ano corrente (nunca 1900).
- `tests/test_api.py`: import do `TestClient` protegido contra `RuntimeError`
  (exige `httpx2`); os testes da API são pulados quando o pacote falta.
- `Runner.run`: parâmetros aninhados (dict dentro de dict, listas) agora são
  renderizados com `render_deep`.
- `Runner.run`: `Step.retries` passou a ser usado (repete em `ConnectorError`) e a
  trilha registra `attempts`.
- `ActionRegistry.dry_run` deixou de ser decorativo: `default_registry` o aplica
  em cada ação.
- `pyproject.toml`: licença no formato PEP 639 (`license = "Apache-2.0"`,
  `license-files`), sem classifier de licença; `setuptools>=77`.

### Adicionado

- `orisiem/actions.py`: ações SOAR padrão (`notify.webhook`, `notify.file`,
  `ticket.create`, `case.add_note`, `firewall.block_ip`, `host.isolate`,
  `enrich.ip`) com dry-run, validação de destino HTTPS/público e confinamento de
  arquivo ao diretório base.
- `orisiem/ratelimit.py`: `FixedWindowLimiter`; `create_app` aceita
  `rate_limit_per_minute` (0 desliga) e responde 429.
- `orisiem/store.py`: janelas de eventos e alertas indexadas por tenant
  (consulta O(limit) em vez de O(total)).
- `playbooks/resposta-bruteforce.yml`: playbook de exemplo.
- Testes: render aninhado, retries, playbook de exemplo, ações padrão, rate limit,
  isolamento de eventos por tenant, janela com `maxlen`.

## [1.0.0] - 2026-12-26

Reescrita completa do núcleo. O pacote `siem_soar` foi substituído por `orisiem`,
com API, CLI, suíte de testes e documentação próprias.

### Adicionado

- Pacote `orisiem` com uma única dependência externa (`PyYAML`).
- Parsers de ingestão para JSON/JSONL, syslog (RFC 3164 e ISO-8601), CEF, pares
  chave=valor e texto livre, com quarentena para entradas vazias.
- Normalização para schema canônico com tabela de aliases e inferência de ação.
- Motor de detecção com operadores em allowlist (`eq`, `neq`, `contains`, `in`,
  `cidr`, `re`, `glob`, `gt/gte/lt/lte`, `exists`) e condição booleana sem `eval`.
- Correlação temporal (`event_count`, `value_count`, `temporal_ordered`) com
  inserção ordenada (evento fora de ordem não corrompe a janela) e cooldown.
- Scoring de risco de incidente e de exposição, com faixas e exemplo documentado.
- Deduplicação de alertas por regra, entidade e bucket de tempo.
- Indicadores CTI com TLP, confiança e validade.
- Store com casos e SLA em SQLite e trilha de auditoria encadeada por hash.
- RBAC por chave de API com comparação em tempo constante.
- SOAR com dry-run, aprovação humana e render de template seguro.
- API FastAPI opcional e CLI (`demo`, `rules`, `ingest`).
- Documentação detalhada em `docs/` e docstrings em todos os módulos.
- CI com matriz 3.11/3.12/3.13, validação de regras, ruff, bandit e cobertura.

### Removido

- `src/siem_soar/`, `src/ori_api_cli/`, `src/ori_cti_connectors/`,
  `src/ori_vuln_feeds/`, `src/siem_soar_mvp.py`.
- `backend/`, `regras/`, `playbooks/`, `scripts/`, `install.sh`,
  `requirements.txt`, `.gitlab-ci.yml` e os diretórios stub vazios.
- Testes antigos e documentação que descrevia a arquitetura anterior.

### Mantido

- `frontend/dashboard/`, `automations/n8n/`, `infra/`, `exemplos/`, `examples/`
  e `.github/`.

## [0.4.0] - 2026-12-25

- Ingestão universal, normalização ECS/OCSF-like, centro de comando SOC/NOC,
  módulo CTI offline, conectores mock, scoring de vulnerabilidade e SOAR.

## [0.1.0] - 2026-12-25

- MVP inicial SIEM+SOAR original.
