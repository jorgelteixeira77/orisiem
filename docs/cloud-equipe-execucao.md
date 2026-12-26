# ORI SIEM — Equipe de especialistas cloud e plano de execução

Data: 25/12/2026. **Nada contratado, nenhum gasto, nenhuma conta criada,
nada publicado.** Execução em cloud depende de aprovação explícita do Chefe
e de login/cadastro feitos por ele no site oficial. Lab somente com dados
sintéticos.

## Equipe criada: 27 especialistas (3 por função)

| Função | Especialista 1 | Especialista 2 | Especialista 3 |
|---|---|---|---|
| Arquitetura Cloud | desenho-alvo 1 VM | portabilidade/IaC | evolução lab→piloto→produção |
| DevOps/SRE | pipeline/deploy | Docker/Podman multi-arch | SLO/runbooks/on-call |
| Segurança Cloud | IAM/MFA/SSH/segredos | hardening Ubuntu/CIS | TLS/proxy/LGPD/threat model |
| FinOps | custo zero Oracle | TCO/custo por teste | tags/revisão/riscos |
| Rede | VCN/firewall | WireGuard/SSH/DNS privado | ingestão/mTLS/tenants/DDoS |
| Banco/Dados | persistência lab 1 VM | multi-tenant RLS/ClickHouse/Parquet | qualidade/schema/cripto/LGPD |
| Observabilidade | Prometheus/Grafana/OTel | alertas/health/dashboards | auditoria/custo/retenção |
| Backup/DR | snapshot/restic/externo | RPO/RTO/restore testado | destruir/recriar via IaC |
| QA Cloud | smoke/integração | performance ARM×x86 | segurança/isolamento/restore |

Entregas detalhadas: documentos `16-*.md` nesta pasta (21 arquivos) +
`hidden_files/cloud-team/qa-cloud-1-3-*.md` +
`hidden_files/qualidade/devops1-deploy-lab.md`. Arquitetura 1–3 foi entregue
em relatório e está sintetizada abaixo.

## Decisões consolidadas

1. **Alvo principal:** Oracle Always Free **sem PAYG**, São Paulo/Vinhedo,
   Ampere A1 **2 OCPU/12 GB**, Ubuntu 24.04 ARM64, **R$ 0**. Sem PAYG o
   cartão não pode ser cobrado; não perseguir 4 OCPU/24 GB.
2. **Plano B:** Hetzner CX22/CX23 x86 2 vCPU/4 GB, teto a aprovar
   (~€ 6,49/mês com IPv4, ex-VAT/IOF), por hora, destruir após testes.
   Servidor desligado continua cobrando.
3. **Nó único, sem Kubernetes no lab.** Perfis de recurso
   `oracle-12gb` / `hetzner-4gb`, mesmo código, imagens multi-arch
   amd64+arm64 fixadas por digest, SBOM/assinatura/scan no CI.
4. **Dashboard nunca público:** bind `127.0.0.1:8080`, acesso por túnel SSH
   (padrão) ou WireGuard; SSH só por chave Ed25519 do CIDR do operador;
   firewall em duas camadas (provedor + UFW), atenção à Security List
   padrão da Oracle que libera SSH de `0.0.0.0/0` se não removida.
5. **IaC OpenTofu/Terraform + cloud-init + Ansible**, state separado por
   provedor, segredos fora do Git, VM descartável e recriável em ≤30–60 min.
   Código preparado em `~/workspace/projetos/siem-soar/infra/`.
6. **Dados:** lab-MVP SQLite WAL + raw NDJSON; alvo PostgreSQL RLS +
   ClickHouse (OpenSearch só se busca reprovar); cold Parquet/Iceberg.
   Dimensionamento lab: 50 EPS contínuo, rajada 500 EPS/1 h — quem limita
   é disco/retenção, não CPU. Parse medido x86: ~4.855 EPS (50 mil eventos).
7. **Observabilidade leve:** Prometheus+Grafana+node-exporter (~1 GiB),
   completo +OTel/Loki/Tempo (~2,2 GiB), só localhost; canário sintético
   ponta a ponta; SIEM monitorando a si mesmo com watchdog externo.
8. **Backup 3-2-1-1-0:** snapshot do provedor é rollback, não DR; restic
   cifrado diário + cópia **fora** da conta do lab + Git como fonte da
   verdade. Lab: RPO ≤24 h, RTO ≤2–4 h. Lacuna atual: falta comando
   `restore`+checksum+cifra no instalador (backlog nº 1).
9. **FinOps:** allowlist fechada, quotas antes da VM, budget R$ 1 como
   tripwire (não bloqueia), tags/centro `CC-ORI-LAB`, revisão semanal,
   stop-loss: qualquer cobrança >R$ 0 = parar e remover em 24 h.
10. **QA go/no-go:** GO lab fechado sintético após aprovação; NO-GO
    multi-tenant real/dashboard público/SOAR real até fechar P0
    (restore, RLS completo, TLS/RBAC de borda, KMS, pentest cross-tenant).

## IaC preparada no repositório

`~/workspace/projetos/siem-soar/infra/`:

- `terraform/oracle/` — VCN, subnet, security list só SSH do operador,
  VM A1 com validação de franquia (≤2 OCPU/≤12 GB), cloud-init
- `terraform/hetzner/` — servidor + firewall só SSH do operador
- `cloud-init/user-data.yaml` — usuário `oriops`, SSH por chave, UFW,
  fail2ban, unattended-upgrades
- `ansible/playbook.yml` — convergência idempotente chamando `install.sh`
- `observability/` — Prometheus/Grafana/node-exporter só localhost
- `scripts/smoke-test.sh` — verificação pós-deploy somente leitura
- `.gitignore` reforçado: tfvars/state/segredos nunca no Git

Validação local: YAML OK, `bash -n` OK. `tofu/terraform/ansible` não
instalados neste ambiente — `validate/plan` ficam para a janela aprovada.

## Plano de execução (após aprovação do Chefe)

1. Chefe cria conta Oracle (home region São Paulo/Vinhedo, MFA FIDO2/TOTP,
   cartão por ele no site oficial), **sem PAYG**.
2. Gerar chave SSH Ed25519; preencher `terraform.tfvars` local (nunca Git).
3. `tofu init && tofu plan` — revisar franquia/rede/custo R$ 0 antes do apply.
4. `tofu apply` (só com sim explícito) → cloud-init → Ansible `--check` → apply.
5. Smoke test + suíte completa na VM ARM + demo sintético + scan externo
   (só SSH do operador visível; dashboard inacessível de fora).
6. Backup externo + drill destruir/recriar cronometrado + custo $0.00 no painel.
7. Se faltar capacidade A1 por ~7 dias: pedir aprovação do teto Hetzner.

## Decisões pendentes do Chefe

- Aprovar Oracle Always Free R$ 0 sem PAYG (recomendado) ou teto Hetzner.
- Canal de alertas do lab (e-mail/Telegram) e P1 fora de horário.
- Destino externo de backup (PC/disco offline vs. segundo provedor).
- Hot padrão futuro 7 vs. 14 dias; OpenSearch vs. ClickHouse após medição.
