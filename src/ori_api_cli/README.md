# ORI SIEM API/CLI (`ori_api_cli`)

Camada original, offline e só com biblioteca padrão sobre o núcleo CTI
(`siem_soar.cti`): importar IOC, enriquecer alerta, calcular score e
listar feeds. Nenhum subcomando busca rede — caminho `http(s)://` é
recusado — e nenhum dado real é necessário: as fixtures
(`ori_api_cli.fixtures`) são sintéticas (IPs RFC 5737, domínios
`.invalid`, relógio fixo).

## CLI

A partir da raiz do projeto:

```bash
PYTHONPATH=src python3 -m ori_api_cli --help
PYTHONPATH=src python3 -m ori_api_cli importar-ioc exemplos/iocs.json exemplos/iocs.csv
PYTHONPATH=src python3 -m ori_api_cli enriquecer-alerta alerta.json --ioc exemplos/iocs.json
PYTHONPATH=src python3 -m ori_api_cli calcular-score alerta.json --ioc exemplos/iocs.csv
PYTHONPATH=src python3 -m ori_api_cli listar-feeds --ioc exemplos/iocs.json --formato texto
```

- Saída JSON por padrão; `--formato texto` para leitura humana.
- `-` lê de stdin (arquivo de IOC ou alerta); `--saida ARQUIVO` grava
  a saída em arquivo (troca atômica) em vez de imprimir.
- `--agora 2026-12-25T21:00:00Z` fixa o relógio (expiração/match
  reproduzíveis); sem ele, o enriquecimento usa o carimbo do alerta.
- `--min-confianca N` (0–100, padrão 50): confiança efetiva mínima
  para um IOC casar.
- `importar-ioc`: `--detalhar` inclui os indicadores normalizados,
  `--fonte-padrao` nomeia registros sem `source`/`feed`,
  `--formato-entrada json|jsonl|csv` força o formato e `--estrito`
  sai com código 3 se algum registro for rejeitado. Registro inválido
  é contado com o motivo, sem derrubar a importação.
- Códigos de saída: `0` ok, `2` erro de entrada/uso, `3` rejeição
  com `--estrito`.

O alerta é um objeto JSON qualquer; campos de evento são lidos do
topo e de `event`/`context`/`fields`/`group_key` (formato do
`Alert.to_dict()` do núcleo). O enriquecimento devolve uma cópia com
o bloco `ori` (`matches`, `feeds`, `score`, `severidade_sugerida`,
`avisos`) sem alterar o original nem a severidade declarada.

## Score (0–100, explicável)

| Componente | Regra |
|---|---|
| `severidade_base` | informational 5, low 10, medium 25, high 45, critical 65 (aliases PT; ausente/desconhecida = base neutra 15) |
| `ioc` | 25% da confiança efetiva do match mais forte (máx. 25) |
| `corroboracao` | feeds distintos além do 1º: +3 cada (máx. 6); tipos de IOC além do 1º: +2 cada (máx. 4) |
| `contexto` | criticidade do ativo, usuário privilegiado, desfecho de sucesso, quando presentes (máx. 8) |

Soma com teto 100. Faixas: `<20` informational, `<40` low, `<65`
medium, `<85` high, `≥85` critical. Cada ponto vem explicado em
`score.explicacao`; mais evidência nunca reduz o score. Um alerta já
enriquecido pode ser pontuado de novo sem IOCs: `calcular-score`
reaproveita `ori.matches`.

## API programática

```python
from ori_api_cli import OriApi
from ori_api_cli.fixtures import alerta_sintetico, iocs_csv_sinteticos

api = OriApi(min_confianca=50)
api.importar_texto(iocs_csv_sinteticos(), formato="csv")
# ou: api.importar_arquivos(["exemplos/iocs.json", "exemplos/iocs.csv"])
alerta = api.enriquecer_alerta(alerta_sintetico())
print(alerta["ori"]["score"], api.listar_feeds()["feeds"])
```

`listar_feeds` agrega por fonte: indicadores (multi-fonte conta em
cada feed; o total distinto vai em `total_indicadores`), ativos,
revogados, expirados, tipos, tags, confiança média/máxima da fonte,
primeiro/último visto e próxima expiração.

## Testes

```bash
python3 -m unittest tests.test_api_cli -v   # ou discover -s tests
```
