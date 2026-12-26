# Changelog

Todas as mudanças relevantes do ORI SIEM são documentadas aqui.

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
