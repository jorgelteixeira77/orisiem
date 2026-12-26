# Regras e playbooks

## Regras de detecção

Regras são YAML originais em `regras/`, inspiradas em conceitos públicos de
detecção, sem copiar regras proprietárias. Estrutura conceitual:

```yaml
id: AUTH-001
title: Falhas repetidas de autenticação
severity: high
logsource: {product: ssh}
detection:
  selection:
    event.action: authentication
    event.outcome: failure
  condition: selection
correlation:
  type: event_count
  group_by: [source.ip, user.name]
  timespan: 5m
  threshold: 5
mitre: [T1110]
```

Consulte os arquivos em `regras/` para a sintaxe exata aceita pela versão
atual. Seleções suportam igualdade e modificadores documentados no código de
`rules.py`; a condição booleana é interpretada por parser próprio, sem `eval`.
Regra inválida deve falhar no carregamento/teste, nunca silenciosamente em
produção.

Correlações cobrem contagem em janela, valores distintos e sequência temporal
ordenada. Toda regra nova precisa de evento positivo, evento negativo,
fronteira de janela/limiar e teste de deduplicação.

## Playbooks SOAR

Playbooks são YAML em `playbooks/` e descrevem gatilho, passos, conector,
parâmetros, condição e necessidade de aprovação.

```yaml
id: PB-AUTH-001
title: Resposta a força bruta
trigger: {rule_id: AUTH-001}
steps:
  - id: enriquecer
    connector: enrich
    params: {ip: "{{ alert.source.ip }}"}
  - id: bloquear
    connector: blocklist
    requires_approval: true
    params: {ip: "{{ alert.source.ip }}", reason: "força bruta"}
```

O template acessa somente dados permitidos do alerta/contexto, sem atributos
Python. Dry-run é o padrão; aprovação é por passo; retries são limitados;
cada execução registra status, entrada sanitizada, saída, erro e rollback
esperado. Conectores de exemplo são simulados/auditáveis e recusam destinos
privados ou caminhos fora da base quando aplicável.

## Checklist de contribuição

- ID estável, título claro, severidade e MITRE quando aplicável.
- Fixture sintética positiva/negativa e teste automatizado.
- Sem IP/domínio/hash real, segredo ou dado pessoal.
- Impacto, falso positivo provável e ação recomendada documentados.
- Playbook destrutivo com aprovação, dry-run, idempotência e rollback.
