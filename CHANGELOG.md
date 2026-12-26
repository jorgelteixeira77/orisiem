# Changelog

Todas as mudanças relevantes do ORI SIEM serão documentadas aqui.

O formato segue, de forma simplificada, [Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/) e versionamento semântico quando houver releases.

## [Não lançado]

### Corrigido

- CI Python (GitHub Actions e GitLab CI) falhava em ambiente limpo com `ModuleNotFoundError: yaml`: PyYAML agora declarada em `pyproject.toml`/`requirements.txt`, instalada nos dois CIs e pelo `install.sh` (`python3-yaml` + venv com system-site-packages). README atualizado (286 testes, URL oficial, instalação com dependências).

### Adicionado

- Estrutura profissional de repositório GitHub.
- README com identidade visual, arquitetura, funcionalidades, instalação, uso, testes e roadmap.
- Templates de issue e pull request.
- GitHub Actions para testes Python e verificação do dashboard.
- Guias de contribuição, conduta, segurança e suporte.
- Documentação organizada de arquitetura, dashboards, CTI/feeds e roadmap.
- Documentação completa do código: docstrings, módulos, API/CLI, fluxos, regras/playbooks, testes/exemplos, decisões, glossário e guia do desenvolvedor.
- Multi-tenancy com isolamento por cliente/ambiente, administração centralizada de especialistas, IAM RBAC+ABAC, papéis N1/N2/N3/CTI/auditor/cliente, MFA/OIDC/SAML (interfaces), sessões revogáveis, chaves por tenant, break-glass e auditoria encadeada por hash.
- Gerador determinístico de índice e referência pública por AST (`scripts/generate_docs_index.py`).

## [0.4.0] - 2026-12-25

### Adicionado

- Ingestão universal de logs com detecção automática por registro.
- Normalização ECS/OCSF-like, quarentena, qualidade/confiança e schema evolution.
- Centro de comando SOC/NOC com 15 telas operacionais e dados sintéticos.
- Módulo CTI offline com IOCs, dedupe, confiança, expiração e allowlist.
- Conectores mock de CTI e vulnerabilidades.
- Score explicável de vulnerabilidade e risco.
- Correlação, regras YAML e playbooks SOAR com dry-run/aprovação.
- Suíte com 250 testes executados e 22 expected failures documentadas.

## [0.1.0] - 2026-12-25

### Adicionado

- MVP inicial SIEM+SOAR original.
- Ingestão JSON/JSONL e syslog.
- Correlação inicial e playbook simulado.
- Documentação inicial de produto, arquitetura e roadmap.
