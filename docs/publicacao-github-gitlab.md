# Publicação GitHub e GitLab — ORI SIEM

> Status: repositório local pronto. **Nada publicado** até login correto
> (`jorgelteixeira77@gmail.com`) e aprovação final do Chefe.

## O que já está pronto localmente

- Código, dashboards, documentação completa, licença Apache-2.0.
- GitHub Actions: `.github/workflows/ci.yml` (Python 3.11/3.12/3.13 + dashboard).
- GitLab CI: `.gitlab-ci.yml` (mesma matriz + instalador Ubuntu dry-run).
- Templates de issue/PR, Dependabot, CONTRIBUTING, SECURITY, CODE_OF_CONDUCT.

## Publicar no GitHub (após login)

1. Criar organização/repositório `orisiem` (público, sem README inicial).
2. `git remote add origin https://github.com/orisiem/orisiem.git`
3. Revisar visibilidade, licença e marca (INPI classes 9/42 pendente).
4. `git push -u origin main`
5. Confirmar CI verde em Actions.

## Espelhar/testar no GitLab (após login)

1. Criar projeto `orisiem/orisiem` no GitLab.
2. `git remote add gitlab https://gitlab.com/orisiem/orisiem.git`
3. `git push gitlab main`
4. Confirmar pipeline verde (test/dashboard/installer).
5. Opcional: configurar mirror automático GitHub → GitLab.

## Gates antes de release público/produção

- Corrigir defeitos prioritários do relatório de qualidade (expected failures).
- Confirmar marca no INPI e domínio `orisiem.com`.
- Revisão jurídica de licenças de feeds/CTI.
- Nenhum dado real/cliente em repositório ou CI; apenas sintéticos.
