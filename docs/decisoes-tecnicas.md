# Decisões técnicas

Registro resumido das decisões do MVP. Decisão nova relevante deve entrar aqui
com contexto, alternativa rejeitada e consequência.

## ADR-001 — Código original e interoperável

Conceitos públicos de SIEM/SOAR, ECS, OCSF, MITRE e Sigma-like podem orientar
interoperabilidade, mas código, regras, textos e ativos proprietários não são
copiados. Isso protege licença e permite auditoria da origem.

## ADR-002 — Python e biblioteca padrão no MVP

O núcleo roda sem dependência externa obrigatória para facilitar laboratório,
revisão e portabilidade. Escala futura pode separar coletores, fila, busca e
workflow sem mudar os contratos canônicos.

## ADR-003 — Normalização ECS-like com projeção OCSF-like

ECS facilita leitura operacional e OCSF facilita interoperabilidade. Campos
desconhecidos são preservados; schema evolution registra novos campos/tipos e
conflitos em vez de descartar evidência.

## ADR-004 — Quarentena em vez de falha do lote

Log inválido não pode derrubar a ingestão inteira. O registro é isolado com
motivo, métricas de qualidade são produzidas e o restante continua.

## ADR-005 — Offline/mock antes de feed real

Conectores CTI/vuln nascem como parser + fixture/mock, sem rede/chave. Feed
real exige termos/licença, BYOK em cofre, rate limit, TTL, proveniência e
aprovação. Isso evita vazamento, custo surpresa e redistribuição indevida.

## ADR-006 — SOAR seguro por padrão

Dry-run, aprovação humana para ação destrutiva, template sem `eval`/atributos
Python, conectores com contenção de caminho/destino e auditoria. Automação não
deve transformar alerta falso em incidente operacional.

## ADR-007 — Dashboard estático sintético

O centro de comando valida UX sem backend, CDN ou dado real. A ligação com API
local virá depois de autenticação, autorização, auditoria e contrato estável.

## ADR-008 — Documentação gerada por AST

Índice e referência pública são gerados por `scripts/generate_docs_index.py`,
sem importar o projeto. Guias conceituais continuam escritos à mão; símbolos e
docstrings têm fonte única no código.

## Decisões pendentes

Licença final de distribuição comercial, marca/INPI, persistência, fila,
busca quente/fria, identidade/multi-tenancy, agente/coletores, transporte real
de feeds e modelo de suporte exigem validação antes de produção.
