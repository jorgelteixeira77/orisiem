"""ORI SIEM API/CLI — importar IOC, enriquecer alerta, score, feeds.

Camada original, offline e só com biblioteca padrão, sobre o núcleo
CTI de :mod:`siem_soar`. Uso programático::

    from ori_api_cli import OriApi
    from ori_api_cli.fixtures import alerta_sintetico, iocs_csv_sinteticos

    api = OriApi()
    api.importar_texto(iocs_csv_sinteticos(), formato="csv")
    alerta = api.enriquecer_alerta(alerta_sintetico())
    print(alerta["ori"]["score"], api.listar_feeds()["feeds"])

Uso em terminal: ``PYTHONPATH=src python3 -m ori_api_cli --help``.
"""
from .api import (VERSAO_API, ApiError, OriApi, Score, calcular_score,
                  enriquecer_alerta, listar_feeds, parse_momento)

__version__ = VERSAO_API
__all__ = [
    "ApiError", "OriApi", "Score", "calcular_score", "enriquecer_alerta",
    "listar_feeds", "parse_momento",
]
