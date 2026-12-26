# Arquitetura ORI SIEM

## Objetivo

Ser a camada de operação do SOC: SIEM, SOAR, correlação XDR, UEBA, CTI, vulnerabilidades/ASM e DFIR em uma experiência simples, auditável e auto-hospedável, integrando sensores existentes sem reinventar cada agente.

## Estado atual do MVP

```mermaid
flowchart LR
    A[Arquivos e fluxos de log] --> B[UniversalConnector]
    B --> C[Detecção de formato]
    C --> D[Normalização ECS/OCSF]
    D --> E[Engine de correlação]
    F[IOCs locais] --> G[CTI offline]
    G --> E
    E --> H[Alertas]
    H --> I[Playbooks YAML]
    I --> J[Dry-run / aprovação]
    K[Dashboard sintético] --> L[Operação SOC]
```

Componentes atuais:

- `src/siem_soar/ingest.py`: ingestão universal e normalização automática.
- `src/siem_soar/engine.py`: orquestração de eventos, regras, CTI e playbooks.
- `src/siem_soar/correlation.py`: correlações temporais e agrupamento.
- `src/siem_soar/cti.py`: IOCs, confiança, expiração, allowlist e match.
- `src/ori_cti_connectors/`: conectores CTI mock/offline.
- `src/ori_vuln_feeds/`: vulnerabilidades e score de risco.
- `src/ori_api_cli/`: API/CLI de enriquecimento e feeds.
- `frontend/dashboard/`: centro de comando SOC/NOC estático.

## Arquitetura-alvo

```mermaid
flowchart TB
    subgraph Fontes
      A1[Endpoint / EDR]
      A2[Rede / NDR]
      A3[Identidade / IAM]
      A4[Cloud / SaaS]
      A5[OT / IoT]
      A6[E-mail / Web / DLP]
    end
    A1 --> B[Coletores e agente]
    A2 --> B
    A3 --> B
    A4 --> B
    A5 --> B
    A6 --> B
    B --> C[Gateway mTLS, quotas e DLQ]
    C --> D[Fila durável]
    D --> E[Parse e normalização OCSF]
    E --> F[Enriquecimento: CTI, ativos, identidade, vuln]
    F --> G[Detecção streaming, UEBA e correlação]
    G --> H[Alertas, casos e evidências]
    H --> I[Console SOC]
    H --> J[SOAR durável com aprovação]
    J --> K[Conectores de resposta]
    E --> L[(Busca quente)]
    E --> M[(Parquet/Iceberg frio)]
    F --> N[(PostgreSQL: casos e metadados)]
```

## Decisões de desenho

- **OCSF como modelo canônico**, com projeções ECS/CIM na fronteira quando necessário.
- **Multi-tenancy desde o início**, com isolamento testado e chaves por tenant.
- **OIDC/SAML, MFA e RBAC+ABAC** antes de piloto com dados reais.
- **SOAR seguro:** dry-run padrão, aprovação humana, janela, rollback e auditoria imutável.
- **CTI governado:** proveniência, confiança, TTL, TLP/licença e deduplicação.
- **Vulnerabilidade por risco:** KEV, exploração, EPSS, CVSS, exposição e criticidade.
- **Observabilidade própria:** métricas, traces, saúde de coletores/feeds e custo por fonte.
- **Supply chain:** SBOM, assinatura, checksums e releases reproduzíveis.

## Limites honestos do MVP

- Sem autenticação de produção, RBAC ou multi-tenancy completo.
- Dashboard ainda usa dados sintéticos e não está ligado à API.
- Conectores externos reais exigem BYOK, cofre de segredos e aprovação.
- Não deve ser exposto à internet nem usado com dados reais sem hardening.
