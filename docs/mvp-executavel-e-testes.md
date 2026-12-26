# MVP executável SIEM+SOAR OSS — desenho e testes (Agente Programação 3/3)

Código original, **somente biblioteca padrão do Python 3.10+** (zero dependências,
zero `pip install`): `src/siem_soar_mvp.py` (~600 linhas) + `tests/test_siem_soar.py`.

## Como rodar

```bash
cd workspace/projetos/siem-soar
python3 src/siem_soar_mvp.py demo                     # cenário sintético de ataque
python3 src/siem_soar_mvp.py ingest examples/events.jsonl \
    --db /tmp/siem.db --alerts-out alerts.jsonl --actions-out actions.jsonl
python3 src/siem_soar_mvp.py ingest - < eventos.log   # stdin
SIEM_TOKEN=segredo python3 src/siem_soar_mvp.py serve --port 8765
#   POST /events (JSON, array JSON ou JSONL) · GET /health · GET /alerts
#   header X-API-Token obrigatório se SIEM_TOKEN estiver definido; bind 127.0.0.1
python3 -m unittest discover -s tests -v              # testes
```

Playbook é **dry-run por padrão**. Para "executar" (adaptador simulado, auditado,
nunca bloqueia de fato): `--execute-playbooks --approve block_ip,disable_user`.

## Pipeline

```
arquivo/stdin/HTTP ─▶ parsers ─▶ normalização ECS-like ─▶ correlação (janela deslizante)
                                                              │
                              SQLite/JSONL ◀─ alerta ◀────────┘
                                                  │
                              playbook SOAR (aprovação + idempotência + auditoria)
```

### 1. Ingestão
- JSON/JSONL, syslog clássico (`sshd` Failed/Accepted password) e `key=value`
  (firewall). Limites: linha ≤ 64 KiB, corpo HTTP ≤ 1 MiB.
- Linha inválida vai para **quarentena** (contador `quarantined`), nunca derruba o pipeline.

### 2. Normalização (inspirada no ECS, sem copiar schema proprietário)
Aliases de entrada (`src_ip`/`source_ip`/`src`, `user`/`username`, epoch s/ms, ISO-8601)
viram um evento canônico único:

```json
{"@timestamp":"2026-12-25T21:00:00Z",
 "event":{"id":"…","category":["authentication"],"action":"authentication",
          "outcome":"failure","dataset":"auth","severity":5},
 "source":{"ip":"203.0.113.10","port":null},
 "destination":{"ip":null,"port":null},
 "user":{"name":"admin"},"host":{"name":"srv-01"},"message":"…","tags":[]}
```

IP/porta inválidos viram `null` (validação com `ipaddress`), timestamp sempre UTC.

### 3. Correlação (janela deslizante em memória + cooldown anti-duplicação)

| Regra | Condição | Janela | Severidade | MITRE ATT&CK |
|---|---|---|---|---|
| SIEM-001 Força bruta | ≥5 falhas auth, mesmo IP+usuário | 300s | high (7) | T1110 |
| SIEM-002 Sucesso após falhas | ≥3 falhas e depois sucesso, mesmo IP+usuário | 600s | critical (9) | T1078 |
| SIEM-003 Varredura de portas | ≥10 portas distintas negadas, mesmo IP | 120s | medium (5) | T1046 |

Alerta carrega `alert_id` determinístico, entidade, contagem, `first_seen/last_seen`,
`evidence_event_ids` (rastreabilidade até o evento) e o playbook associado.
Dedup por (regra, entidade estável) com cooldown = janela — sem tempestade de alertas.

### 4. SOAR / playbooks
- Passos por playbook: `collect_evidence`, `notify_soc`, `create_ticket` (automáticos) e
  `block_ip`, `disable_user` (**exigem aprovação explícita**, senão `pending_approval`).
- Estados auditáveis: `dry_run`, `executed_simulated`, `pending_approval`, `skipped_duplicate`.
- **Idempotência** por `alert_id:ação`: reexecutar não repete ação já feita.
- Nenhuma ação real de bloqueio é feita neste MVP — o adaptador é simulado de propósito;
  ligar em firewall/IdP exige conector próprio, credencial no cofre e aprovação humana.

### 5. Persistência
SQLite da stdlib (opcional, `--db`): tabelas `events`, `alerts`, `actions`
(`INSERT OR IGNORE` pela chave primária). Saídas também em JSONL (`--alerts-out/--actions-out`).

## Resultado verificado (execução real, 2026-12-25)

- `demo`: 21 ingeridos, 20 parseados, 1 em quarentena, **3 alertas**
  (SIEM-001 high, SIEM-002 critical, SIEM-003 medium), 13 ações em dry-run.
- `ingest --execute-playbooks --approve block_ip`: 12 `executed_simulated`,
  1 `pending_approval` (`disable_user`, não aprovado) — aprovação funciona como desenhado.
- HTTP: `/health` ok, POST sem token → 401, POST com token → 202 com alertas novos.
- Testes: **17/17 passando** (15 deste módulo + 2 já existentes no repo).

## Desenho de testes (`tests/test_siem_soar.py`, só `unittest`)

| Grupo | Casos |
|---|---|
| Normalização | aliases JSON→ECS; syslog sshd (usuário/IP/host/timestamp); kv firewall; IP inválido→null; malformado→quarentena sem crash |
| Correlação | limiar exato (4 não dispara, 5 dispara); dedup/cooldown; fora da janela não dispara; sucesso após falhas = critical; sucesso limpo não alerta; port scan conta portas **distintas**; entidades diferentes não se misturam |
| Playbook | dry-run padrão não executa; bloqueio sem aprovação fica pendente; com aprovação executa (simulado); reexecução é idempotente |
| Ponta a ponta | demo gera exatamente as 3 regras (1 alerta cada); SQLite persiste eventos/alertas/ações |

Princípios: relógio fixo nos testes (determinístico, sem `sleep`), IPs de documentação
(RFC 5737: 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), limiar testado nos dois lados.

## Limitações honestas do MVP / próximos passos

1. Correlação em memória, processo único: sem fila (Kafka/NATS), sem cluster, sem retenção longa.
   Próximo: separar coletor → fila → motor; armazenamento OpenSearch/ClickHouse.
2. Regras em código: próximo passo é regra declarativa (YAML estilo Sigma) versionada em Git.
3. Sem UI, sem multi-tenant, sem RBAC; HTTP é mínimo (token estático, sem TLS — usar atrás de proxy).
4. Parsers cobrem auth/firewall genéricos; faltam Windows Event, cloud (CloudTrail/Azure), EDR, DNS/proxy.
5. Ações SOAR simuladas: conectores reais (firewall, IdP, ITSM, mensageria) entram como adaptadores
   com aprovação, rollback e trilha de auditoria — nunca ação destrutiva automática sem humano.
6. Eventos fora de ordem são tolerados na janela, mas não há watermark/late-data formal.
