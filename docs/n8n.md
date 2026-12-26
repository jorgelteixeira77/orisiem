# Agentes/workflows n8n — ORI SIEM

Catálogo amplo de **26 workflows importáveis** em
[`automations/n8n/workflows/`](../automations/n8n/workflows/), gerados por
`scripts/generate_n8n_workflows.py`. Originais, **sem credenciais embutidas**:
segredos vêm de variáveis de ambiente do n8n.

## Catálogo

| # | Workflow | Área |
|---|---|---|
| 01 | Ingestão de logs | webhook multi-tenant → normalização |
| 02 | CTI feeds | MISP/OpenCTI/abuse.ch, licença/TTL/confiança |
| 03 | Vulnerabilidades | KEV/EPSS/NVD/OSV/GitHub Advisory |
| 04 | Triagem de alertas | priorização |
| 05 | SOAR aprovação humana | dry-run + aprovação obrigatória |
| 06 | Tickets/ITSM | abertura/atualização |
| 07 | Notificações | roteamento por severidade/tenant |
| 08 | Dashboards refresh | agregações |
| 09 | Backup | diário + restore testado |
| 10 | Healthcheck | 5 min |
| 11 | Qualidade/testes | suite diária |
| 12–13 | GitHub/GitLab CI | status de pipelines |
| 14–15 | Cloud custos/saúde | FinOps e saúde |
| 16–17 | Relatórios executivo e SLA/MTTR | gestão |
| 18 | Identidade/UEBA | IAM/MFA |
| 19 | Ativos/ASM | superfície de ataque |
| 20–23 | EDR, NDR, CSPM, OT passivo | domínios |
| 24 | Compliance LGPD/ISO | evidências mensais |
| 25 | Casos/DFIR | evidências e timeline |
| 26 | Retenção/arquivamento | hot/warm/cold, WORM |

## Instalação (Ubuntu Server + Docker)

```bash
cd automations/n8n
cp .env.example .env   # preencha no servidor, nunca commite
docker compose up -d
```

O compose fixa bind em `127.0.0.1:5678`; exponha somente atrás de reverse
proxy HTTPS (Caddy/Nginx/Cloudflare Tunnel) com autenticação.

## Variáveis (sem segredo no JSON)

- `ORI_API_URL` — base da API do ORI SIEM
- `ORI_API_TOKEN` — token de serviço (escopo mínimo, por tenant quando aplicável)
- `ORI_NOTIFY_URL` — endpoint de notificação/aprovação
- `N8N_ENCRYPTION_KEY` — chave forte, guardada em cofre; sem ela as
  credenciais do n8n não são recuperáveis

## Importar

n8n → Workflows → Import from File → selecione cada JSON. Revise endpoints,
ative um a um e teste com dados sintéticos antes de produção.

## Segurança

- Webhooks: HMAC/assinatura ou token secreto validado no reverse proxy;
  rate-limit e allowlist de origem quando possível.
- Ações destrutivas (workflow 05): **dry-run por padrão e aprovação humana
  obrigatória**; recusa é auditada; link de retomada expira com a execução.
- OT (23): somente ingestão passiva, nenhuma ação automática.
- Multi-tenant: todo webhook exige `tenant_id`; token com escopo mínimo.
- Backup do volume `n8n_data` e da `N8N_ENCRYPTION_KEY` em cofre separado.
- Atualize a imagem fixando versão e testando em lab antes.

## Regenerar/validar

```bash
python3 scripts/generate_n8n_workflows.py
python3 scripts/generate_n8n_workflows.py --check
python3 -m unittest tests.test_n8n_workflows
```
