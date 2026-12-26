# Fluxos operacionais e de dados

## Fluxo de log até alerta

```mermaid
flowchart LR
  A[Arquivo/fluxo local] --> B[Detecção por registro]
  B --> C{Parse seguro?}
  C -- não --> Q[Quarentena com motivo]
  C -- sim --> D[Normalização ECS/OCSF]
  D --> E[Qualidade, schema, MITRE]
  E --> F[Match CTI local]
  F --> G[Regras simples]
  G --> H[Correlação temporal]
  H --> I[Alerta priorizado]
  I --> J[Dashboard/caso]
  I --> K[Playbook dry-run]
  K --> L{Aprovação humana?}
  L -- sim --> M[Ação auditável/rollback]
  L -- não --> N[Aguardar ou encerrar]
```

1. Cada registro é detectado isoladamente; formatos podem vir misturados.
2. Registro inválido, binário, gigante ou XML perigoso vai para quarentena,
   sem interromper o lote.
3. Timestamp sem fuso usa o fuso configurado e é marcado como assumido;
   internamente tudo é convertido para UTC.
4. IOC expirado, revogado, allowlisted ou abaixo da confiança mínima não
   gera match operacional.
5. Regra simples gera alerta imediato; correlação aguarda limiar/janela e
   deduplica por entidade.
6. Playbook nasce em dry-run. Passo destrutivo exige aprovação nominal,
   justificativa no fluxo operacional e registro de impacto/rollback.

## Fluxo CTI

Payload local/mock → parser do provedor → `NormalizedIOC` → normalização de
valor/tipo → dedupe por tipo+valor → fusão de fontes/confiança → TTL e
decaimento → ativo/expirado → match contra IP, domínio, URL, hash e demais
entidades do evento/alerta.

Proveniência, fonte, confiança e expiração acompanham o indicador. Feed
restrito não deve ser redistribuído nem usado para treinar IA sem base legal e
permissão da fonte.

## Fluxo de vulnerabilidades

NVD/KEV/EPSS/OSV/GHSA → parser → registro canônico por CVE/GHSA → fusão sem
perder aliases → CVSS/EPSS/KEV → contexto de exposição/criticidade → score
explicável → ranking. A ordem operacional é KEV e exploração conhecida antes
de probabilidade isolada; score nunca substitui validação do ativo afetado.

## Fluxo do dashboard

Dados sintéticos embutidos → estado/filtros → fila priorizada e telas →
detalhe em drawer → ação rápida → modal de impacto/aprovação → dry-run por
padrão → auditoria/toast. O dashboard atual não chama rede nem executa ação
real; a ligação com API local é etapa futura.

## Falhas esperadas

| Situação | Comportamento |
|---|---|
| Log inválido | quarentena com motivo, lote continua |
| Campo desconhecido | preservado e registrado no schema |
| IP/hash inválido | preservado em `ori.invalid.*`, não vira entidade confiável |
| IOC expirado | não casa; permanece rastreável |
| Feed com item inválido | rejeitado/contado; `strict` pode falhar o lote |
| Playbook sem aprovação | passo destrutivo não executa |
| Webhook privado/HTTP | recusado fora de dry-run |
| Arquivo fora da base | conector de arquivo recusa caminho |
