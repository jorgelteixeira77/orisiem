# Política de Segurança

## Versões suportadas

O ORI SIEM está em fase de MVP. Até a primeira release estável, apenas a branch principal recebe correções de segurança.

| Versão | Suporte |
|---|---|
| `main` | Sim |
| Versões anteriores ao MVP | Não |

## Como reportar uma vulnerabilidade

Não abra issue pública com detalhes exploráveis.

Quando o repositório oficial estiver publicado, use o recurso privado de reporte de vulnerabilidade do GitHub (**Security → Report a vulnerability**), se habilitado. Inclua:

- descrição do impacto;
- versão/commit afetado;
- passos mínimos de reprodução com dados sintéticos;
- evidências sem segredos ou dados reais;
- sugestão de correção, se houver.

Não acesse dados de terceiros, não interrompa serviços e não execute testes destrutivos para demonstrar uma falha.

## Práticas do projeto

- Segredos nunca devem ser commitados.
- Fixtures e exemplos devem ser sintéticos.
- Entradas de log, IOC e feed são tratadas como não confiáveis.
- Ações SOAR destrutivas exigem dry-run, aprovação humana e auditoria.
- Dependências e licenças devem ser revisadas antes da inclusão.
- Releases futuras devem incluir SBOM, checksums e assinatura.

## Divulgação

A divulgação pública deve ocorrer após correção ou mitigação razoável, com crédito ao pesquisador quando autorizado.
