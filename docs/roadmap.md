# Roadmap ORI SIEM

## Fase 1 — MVP operacional

- [x] Nome, identidade visual e posicionamento inicial
- [x] Ingestão universal e normalização automática
- [x] Correlação e regras YAML
- [x] CTI offline e conectores mock
- [x] Vulnerabilidades e score explicável
- [x] SOAR com dry-run e aprovação
- [x] Dashboards SOC/NOC com dados sintéticos
- [x] Testes automatizados e CI
- [ ] API local ligada ao dashboard
- [ ] Persistência de alertas, casos e evidências

## Fase 2 — Piloto seguro

- [ ] OIDC/MFA, RBAC+ABAC e auditoria completa
- [ ] Multi-tenancy testado
- [ ] Agente/coletores empacotados
- [ ] Feeds reais BYOK com cofre de segredos
- [ ] Instalador e documentação de operação
- [ ] SBOM, assinatura, checksums e releases
- [ ] Pilotos autorizados com PMEs/MSSPs
- [ ] Métricas de MTTD, MTTR, SLA e qualidade de detecção

## Fase 3 — Plataforma completa

- [ ] XDR, UEBA e NDR integrados
- [ ] ASM e gestão contínua de exposição
- [ ] DFIR, timeline e evidência verificável
- [ ] Cloud/CNAPP, identidade/ITDR, e-mail/DLP e OT passivo
- [ ] Marketplace de conectores, regras e playbooks
- [ ] Alta disponibilidade, escala horizontal e DR testado
- [ ] Relatórios LGPD, ISO 27001, NIST CSF e CIS

## Critérios antes de produção

- Revisão de marca, licenças e privacidade.
- Threat model e testes de segurança independentes.
- Backup/restore e plano de resposta testados.
- Política de suporte, SLA e atualização definida.
- Nenhum dado real sem autorização e base legal.
