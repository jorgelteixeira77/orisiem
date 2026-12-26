# Relatório — Agente Programação 2/3: motor de regras, correlação, SOAR e conectores

Data: 25/12/2026 · Projeto: SIEM+SOAR open source original (`projetos/siem-soar/`)
Escopo deste agente: motor de regras estilo Sigma (implementação própria), correlação
temporal, playbooks SOAR em YAML e conectores de entrada/saída. Sem código proprietário
copiado; única dependência externa: PyYAML.

## O que foi entregue

| Arquivo | Papel |
|---|---|
| `src/siem_soar/models.py` | `Event`/`Alert`, campos pontilhados, aliases, severidades |
| `src/siem_soar/rules.py` | Parser + motor de regras YAML estilo Sigma |
| `src/siem_soar/correlation.py` | Janela deslizante: `event_count`, `value_count`, `temporal_ordered` |
| `src/siem_soar/playbooks.py` | Playbooks YAML: gatilho, passos, aprovação, `when`, retries, trilha |
| `src/siem_soar/connectors.py` | Entrada JSONL/syslog + normalização; saída webhook/arquivo/ticket/blocklist/enrich/isolamento |
| `src/siem_soar/engine.py` | Orquestração evento → regras → correlação → alerta → SOAR |
| `src/siem_soar/__main__.py` | CLI (`python3 -m siem_soar`) |
| `regras/auth.yml`, `regras/processo-rede.yml` | 9 regras originais (5 detecção + 4 correlação) |
| `playbooks/resposta-bruteforce.yml` | 2 playbooks de resposta |
| `exemplos/eventos.jsonl`, `exemplos/syslog.log` | Massa de demonstração |
| `tests/test_motor_agente2.py` | 14 testes deste agente |

Os loaders ignoram YAML legado sem `id` (ex.: `regras/brute-force.yml` e
`playbooks/auth-bruteforce.yml` do Agente 1), então os três agentes coexistem no
mesmo repositório sem quebra.

## 1. Motor de regras estilo Sigma (original)

Formato próprio, inspirado no conceito Sigma (seleções + condição), sem importar
regras de terceiros:

```yaml
id: auth-falha-001
title: Falha de autenticação
level: medium
logsource: {category: authentication}
detection:
  selection: {event.action: logon, event.outcome: failure}
  filter_contas_servico: {user.name|endswith: $}
  condition: selection and not filter_contas_servico
tags: [attack.credential_access, attack.t1110]
```

- **Modificadores:** `contains`, `startswith`, `endswith`, `re`, `in`, `gt/gte/lt/lte`,
  `exists`, `cidr`. Sem modificador: igualdade case-insensitive com curingas `*`/`?`.
- **Semântica:** lista de valores = OR; vários campos = AND; seleção em lista de mapas = OR de ANDs.
- **Condição:** parser recursivo próprio (sem `eval`): `and/or/not`, parênteses,
  `1 of sel_*`, `all of sel_*`, `1/all of them`. Erro de sintaxe vira `RuleError` com a regra identificada.
- **Aliases de campo:** `src_ip`→`source.ip`, `user`→`user.name`, `action`→`event.action` etc.,
  para aceitar logs legados sem normalização prévia.
- **Ruído controlado:** regra de detecção só vira alerta sozinha se `alert: true` ou
  nível `high/critical`; as demais alimentam apenas a correlação.

## 2. Correlação temporal

Regra de correlação é YAML com bloco `correlation:` sobre acertos de regras de detecção,
com janela deslizante por chave de grupo (`group_by`) e cooldown de 1 janela após disparar
(anti-tempestade de alertas duplicados):

| Tipo | Uso | Regra entregue |
|---|---|---|
| `event_count` | N acertos na janela | Força bruta: 5 falhas/5 min por usuário+IP; port scan: 20 negadas/1 min |
| `value_count` | N valores distintos de um campo | Password spraying: 4 usuários/10 min do mesmo IP |
| `temporal_ordered` | Sequência ordenada de regras | Falha → sucesso (conta possivelmente comprometida), crítico |

`timespan` aceita `30s`, `5m`, `1h`, `1d`; `threshold: {gte: N}` ou `{gt: N}`.
O alerta carrega `group_key`, contagem, primeira/última ocorrência, IDs dos eventos e tags MITRE.

## 3. Playbooks SOAR em YAML

```yaml
id: pb-resposta-bruteforce
trigger: {rule_ids: [corr-bruteforce-001], min_severity: high}
steps:
  - {id: enriquecer-ip, action: enrich.ip, params: {ip: "{{ alert.context.source.ip }}"}, on_error: continue}
  - {id: abrir-ticket, action: ticket.create, params: {titulo: "{{ alert.title }} — {{ alert.context.user.name }}"}}
  - id: bloquear-ip
    action: firewall.block_ip
    requires_approval: true          # pausa e aguarda humano
    when: "alert.severity in [high, critical]"
    params: {ip: "{{ alert.context.source.ip }}", minutes: 60}
```

- Gatilho por `rule_ids`, `tags` e/ou `min_severity`.
- Template `{{ caminho }}` resolvido por busca em dicionário (sem `eval`), inclusive
  chaves com ponto (`alert.context.source.ip`); `when` aceita `==`, `!=`, `>=`, `in [...]`
  ligados por `and`.
- `requires_approval` pausa a execução (`paused_approval`) — passo destrutivo nunca roda
  sozinho; liberação via `approved_steps` na API ou `--aprovar bloquear-ip` na CLI.
- `on_error: stop|continue`, `retries` com backoff curto e trilha completa por passo
  (`ok/skipped/error/awaiting_approval`), sem derrubar o motor em erro de conector.

## 4. Conectores

**Entrada:** `JsonlConnector` (JSONL, linha inválida vira `message`) e `SyslogConnector`
(RFC3164/ISO, extração SSH `Failed/Accepted password`, pares `chave=valor`), ambos com
normalização para campos pontilhados estilo ECS/OCSF.

**Saída (ações SOAR):** `notify.webhook`, `notify.file`, `ticket.create`, `case.add_note`,
`firewall.block_ip` (arquivo de blocklist auditável/reversível, não chama iptables direto),
`enrich.ip` (offline: público/privado/documentação) e `host.isolate` (simulação até existir
agente EDR).

**Segurança por padrão:** `dry_run=True` é o padrão (CLI só executa de verdade com
`--executar`); webhook exige HTTPS fora do dry-run; token só via variável de ambiente
(`token_env`), nunca no YAML; bloqueio recusa IP interno/loopback/link-local/multicast.

## Como rodar

```bash
cd projetos/siem-soar
PYTHONPATH=src python3 -m siem_soar --regras regras --playbooks playbooks \
    --eventos exemplos/eventos.jsonl            # dry-run (padrão)
PYTHONPATH=src python3 -m siem_soar --regras regras --playbooks playbooks \
    --eventos exemplos/syslog.log
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

## Resultado verificado (25/12/2026)

- **Testes:** suíte completa do repositório **31/31 OK** (14 deste agente + MVP e
  `test_siem_soar.py` dos demais agentes), incluindo janela que expira sem disparar,
  spraying por valores distintos, sequência falha→sucesso, aprovação que libera o
  bloqueio em dry-run e recusas de segurança dos conectores.
- **Demo JSONL:** 7 eventos → 7 detecções → **3 alertas** (`corr-bruteforce-001` high,
  `corr-falha-depois-sucesso-001` critical, `proc-shell-reversa-001` critical) →
  **2 execuções SOAR**, ambas `paused_approval` nos passos destrutivos
  (`bloquear-ip`, `isolar-host`), com tickets/notificação gravados em `saida-soar/`.
- **Demo syslog:** 3 eventos SSH parseados (2 falhas + 1 sucesso), 3 detecções, 0 alertas
  (abaixo do limiar, como esperado).

## Limitações honestas e próximos passos

1. Correlação é em memória, processo único: para produção, persistir janela (Redis/SQLite)
   e particionar por `group_by` entre workers.
2. Compatibilidade Sigma é de **conceito/subconjunto**, não total: faltam modificadores
   como `base64offset`, `windash`, `fieldref` e conversão automática de regras SigmaHQ
   (avaliar licença DRL antes de importar qualquer regra de terceiros).
3. `host.isolate` e bloqueio real dependem de agente/EDR e integração com firewall —
   hoje geram artefato/simulation auditável.
4. Sem deduplicação entre alertas de detecção e correlação do mesmo incidente, nem
   supressão por janela de manutenção — candidato natural à próxima iteração.
5. Webhook sem assinatura HMAC de saída; adicionar antes de expor a terceiros.
