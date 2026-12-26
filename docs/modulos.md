# Módulos do ORI SIEM

Mapa do código atual (MVP local, Python 3.11+, somente biblioteca padrão no
núcleo). A referência de símbolos públicos é gerada em
[referencia-codigo.md](referencia-codigo.md); este guia explica a
responsabilidade de cada módulo e como eles se conectam.

## Visão por pacote

| Pacote/área | Responsabilidade | Entrada típica | Saída |
|---|---|---|---|
| `src/siem_soar/` | Núcleo: ingestão, normalização, regras, correlação, CTI local, SOAR | logs, regras YAML, playbooks YAML, IOCs | eventos, alertas, execuções auditáveis |
| `src/ori_cti_connectors/` | Parsers/mock de provedores CTI | payload já obtido ou fixture | `NormalizedIOC` deduplicado |
| `src/ori_vuln_feeds/` | Parsers/mock de vulnerabilidades e score | payload/fixture NVD, KEV, EPSS, OSV, GHSA | registro fundido e risco explicável |
| `src/ori_api_cli/` | Fachada offline de IOC/alerta/score/feeds | arquivos locais ou objetos Python | JSON/texto e dicionários |
| `frontend/dashboard/` | Centro de comando SOC/NOC estático | dados sintéticos embutidos | telas, fila, busca, ações simuladas |
| `backend/mvp.py`, `src/siem_soar_mvp.py` | MVPs executáveis/demonstração | linhas sintéticas/arquivos locais | alertas e ações simuladas |
| `scripts/` | Benchmarks de qualidade e geração de docs | fixtures sintéticas | métricas e índice/referência |
| `tests/` | Regressão, qualidade e segurança estática | fixtures sintéticas | suíte `unittest` |

## Núcleo `siem_soar`

- `models.py` — `Event` e `Alert`, timestamps, severidade, flatten e
  fingerprint. É o contrato comum entre ingestão, detecção e SOAR.
- `ingest.py` — detecção automática de formato e normalização universal:
  JSON/JSONL, syslog RFC 3164/5424, CEF, LEEF, CSV/TSV, XML/Windows,
  `key=value`, Apache/Nginx, cloud, firewall/proxy/DNS/e-mail/EDR/OT e texto
  livre. Produz campos ECS-like, projeção OCSF-like, qualidade/confiança,
  quarentena e `SchemaRegistry`. Ver [ingestao-normalizacao.md](ingestao-normalizacao.md).
- `connectors.py` — conectores de entrada JSONL/syslog e conectores de ação
  SOAR (webhook, arquivo, blocklist, enriquecimento) com proteções contra
  destino privado, caminho fora da base e execução sem dry-run/aprovação.
- `rules.py` — regras declarativas YAML originais, seleções/modificadores,
  condição booleana sem `eval` e geração de alerta simples.
- `correlation.py` — janelas temporais, limiar, valores distintos,
  agrupamento e sequências ordenadas (ex.: falhas seguidas de sucesso).
- `cti.py` — IOC local JSON/JSONL/CSV/STIX-like: normalização/refang,
  dedupe, confiança com decaimento, expiração, allowlist e match em eventos.
  Ver [cti.md](cti.md).
- `playbooks.py` — playbooks YAML, template seguro sem acesso a atributos
  Python, condição `when`, retries, aprovação e execução auditável.
- `engine.py` — orquestra regras, correlação, CTI e playbooks sobre eventos.
- `__main__.py` — CLI principal (`python3 -m siem_soar`).

## CTI externo `ori_cti_connectors`

`models.py` define `NormalizedIOC`, confiança/TTL e dedupe; `connectors_cti.py`
contém parsers e conectores mock de MISP, OpenCTI, OTX, AbuseIPDB, URLhaus,
MalwareBazaar e ThreatFox; `fixtures.py` traz payloads sintéticos. Transporte
real é injetado pelo chamador: sem transporte configurado, nenhum acesso de
rede é feito e nenhuma chave é lida pelo pacote.

## Vulnerabilidades `ori_vuln_feeds`

`models.py` define o registro canônico e fusão entre fontes; `connectors.py`
faz parse de NVD, CISA KEV, EPSS, OSV e GitHub Advisory; `cvss.py` calcula
CVSS v3 a partir do vetor; `scoring.py` combina KEV, EPSS, CVSS, exposição e
criticidade de forma explicável; `store.py` mantém/rankeia registros em
memória; `fixtures.py` fornece dados sintéticos offline.

## API/CLI `ori_api_cli`

`api.py` expõe `OriApi` e funções de importar IOC, enriquecer alerta,
calcular score e listar feeds. `cli.py` é apenas a borda de terminal
(argumentos, leitura/escrita local, formato JSON/texto e códigos de saída).
`fixtures.py` contém alerta/IOCs sintéticos para exemplos e testes.

## Frontend, regras, playbooks e exemplos

- `frontend/dashboard/index.html` — shell acessível do centro de comando.
- `frontend/dashboard/styles.css` — tema, responsividade e impressão.
- `frontend/dashboard/app.js` — dados sintéticos, renderização das telas,
  busca global, fila priorizada, gráficos/mapas SVG e ações com aprovação.
- `regras/*.yml` — regras de detecção de exemplo.
- `playbooks/*.yml` — respostas de exemplo, sempre seguras por padrão.
- `exemplos/` e `examples/` — fixtures sintéticas; nunca dados reais.
- `agente/` e `coletores/` — espaço reservado/documentado para agente e
  coletores futuros; não são ainda um agente de produção.

## Regra de dependência

```text
logs/IOCs/payloads locais
        │
        ▼
ingest + cti + parsers de feeds ──► modelos canônicos
        │                              │
        ▼                              ▼
regras/correlação/score ───────► alertas/casos ──► dashboards
                                       │
                                       ▼
                              playbooks com aprovação
```

Pacotes de feed não dependem da CLI; a CLI depende dos pacotes. O dashboard
atual é independente e sintético, ainda não consome a API local.
