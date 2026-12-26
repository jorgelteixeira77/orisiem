# Dashboards ORI SIEM

O dashboard é o centro de comando SOC/NOC do ORI SIEM: uma área de operação pensada para analistas N1/N2/N3, coordenação, liderança e equipes enxutas.

## Telas

1. Centro de Comando
2. Executivo
3. Operações/Alertas
4. CTI
5. Vulnerabilidades
6. Ativos/ASM
7. Identidade/UEBA
8. Rede/NDR
9. Endpoint/EDR
10. Cloud
11. OT
12. SOAR/Playbooks
13. SLA/MTTR
14. MITRE ATT&CK
15. Compliance LGPD/ISO

## Recursos operacionais

- Menu lateral com ícones e badges.
- Busca global com atalho `/`.
- Fila de alertas priorizada por score, severidade, SLA e responsável.
- KPIs clicáveis e drawer de detalhes.
- Mapa MITRE ATT&CK clicável.
- Mapa operacional de usuários, perímetro, identidade, servidores, cloud e OT.
- Ações rápidas com modal de aprovação, impacto, rollback e dry-run padrão.
- Auditoria recente e exportação de evidências simulada.
- Acessibilidade, teclado, responsividade e impressão básica.

## Executar

```bash
cd frontend/dashboard
python3 -m http.server 8000
# http://localhost:8000
```

## Limitações atuais

Dados 100% sintéticos, sem backend, autenticação ou persistência. A integração com API local, WebSocket, RBAC e testes automatizados de UI está no roadmap.

Documentação detalhada: [frontend/dashboard/README.md](../frontend/dashboard/README.md).
