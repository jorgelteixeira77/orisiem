# SOAR

## Playbook

```yaml
id: pb-resposta-bruteforce
    title: Resposta a força bruta
    trigger:
      rule_ids: [corr-bruteforce-001]
      min_severity: high        # opcional
      tags: [attack.credential_access]   # opcional
    steps:
      - id: enriquecer
        action: enrich.ip
        params: {ip: "{{ alert.context.source.ip }}"}
        on_error: continue
      - id: notificar
        action: notify.webhook
        params: {url: "https://exemplo.invalid/hook", text: "{{ alert.title }}"}
        token_env: SIEM_TOKEN
      - id: bloquear
        action: firewall.block_ip
        requires_approval: true
        params: {ip: "{{ alert.context.source.ip }}", minutes: 60}
```

## Regras de execução

| Regra | Comportamento |
|---|---|
| Ação precisa estar registrada | Nome fora da allowlist → `ConnectorError` |
| `requires_approval: true` | Execução pausa com `status="paused_approval"` até o passo constar em `approved_steps` |
| `on_error: stop` (padrão) | Erro no passo interrompe o playbook |
| `on_error: continue` | Erro é registrado na trilha e o fluxo segue |
| Dry-run | `ActionRegistry(dry_run=True)` é o padrão |
| Render | `{{ caminho }}` lê apenas chaves de dados; não acessa atributos Python |

## Ações registradas por `default_registry`

> O registro de conectores de saída do núcleo v2 expõe apenas ações
> declaradas em `ActionRegistry`. Qualquer nova ação precisa de `register()`
> explícito no código.

| Ação | Efeito |
|---|---|
| `notify.webhook` | POST JSON; exige HTTPS |
| `notify.file` | Grava JSONL local |
| `ticket.create` | Grava ticket em JSONL |
| `case.add_note` | Grava nota de caso em JSONL |
| `firewall.block_ip` | Gera linha de blocklist (não chama iptables) |
| `host.isolate` | Simulação; aguarda conector EDR |
| `enrich.ip` | Classifica escopo do IP (offline) |

## Fluxo

```mermaid
flowchart LR
    A["Alert"] --> B["Playbook.triggered_by"]
    B --> C["Runner.run"]
    C --> D["requires_approval?" ]
    D -->|"sim, sem aprovação"| E["paused_approval"]
    D -->|"não"| F["render params"]
    F --> G["ActionRegistry.run"]
    G --> H["trail"]
```

## Trilha

`Execution.trail` registra, por passo: `step`, `status` (`ok`, `error`,
`awaiting_approval`), `result` ou `error`. A trilha é o que permite auditoria e
reversão manual.

## Regra de ouro

Nenhuma ação de impacto (bloqueio, isolamento, reset de credencial) roda sem
aprovação explícita e registro de quem aprovou.
