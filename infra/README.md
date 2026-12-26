# ORI SIEM — Infraestrutura cloud (lab)

Preparação de execução em cloud **sem contratação automática**. Nenhum
`apply` deve ser executado sem aprovação explícita do responsável, conta
própria, revisão de custo e confirmação de que só dados sintéticos serão
usados no laboratório.

## Alvos

| Alvo | Uso | Perfil lab | Custo esperado |
|---|---|---|---|
| Oracle Cloud Always Free | principal | Ampere A1 2 OCPU / 12 GB, Ubuntu 24.04 ARM64, São Paulo/Vinhedo | R$ 0 dentro da franquia |
| Hetzner Cloud | plano B | CX22/CX23 2 vCPU / 4 GB, Ubuntu 24.04 x86_64 | ~€ 4,49–5,99/mês, por hora |

Preços e franquias mudam: confirmar no provedor antes de aprovar.

## Estrutura

- `terraform/oracle/` — VM, VCN/subnet, security list restrita (OpenTofu/Terraform)
- `terraform/hetzner/` — servidor + firewall restrito
- `cloud-init/user-data.yaml` — bootstrap Ubuntu (usuário, SSH por chave, UFW, fail2ban, updates)
- `ansible/` — configuração idempotente pós-provisionamento
- `observability/` — Prometheus/Grafana leves (opcional, só rede privada)
- `scripts/smoke-test.sh` — verificação pós-deploy

## Princípios inegociáveis do lab

1. Dashboard **nunca** público: bind `127.0.0.1:8080`, acesso por túnel SSH/VPN.
2. SSH só por chave e só do CIDR do operador (`ssh_source_cidr` obrigatório, sem default aberto).
3. Somente dados sintéticos; nenhum log real/de cliente.
4. Segredos fora do Git: variáveis via ambiente/cofre, `*.tfvars` ignorados.
5. Custo travado: Oracle dentro da franquia Always Free; Hetzner com teto aprovado e destruição após testes.
6. IaC é a fonte da verdade: destruir e recriar a VM deve ser procedimento testado.

## Fluxo (após aprovação e login do responsável)

```bash
# 1) Provisionar (escolher UM alvo)
cd infra/terraform/oracle   # ou infra/terraform/hetzner
cp terraform.tfvars.example terraform.tfvars  # preencher localmente, nunca commitar
tofu init && tofu plan      # revisar custo/rede antes de qualquer apply
# tofu apply                # SOMENTE com aprovação explícita

# 2) Configurar
cd ../../ansible
ansible-playbook -i inventory.example.ini playbook.yml --check --diff

# 3) Validar
../scripts/smoke-test.sh <host>
```

## Gates antes de qualquer dado real

Autenticação forte/MFA no produto, TLS com domínio próprio, persistência
multi-tenant com RLS, KMS, backup externo cifrado com restore testado,
pentest cross-tenant e revisão LGPD/licenças. Lab sintético não é produção.
