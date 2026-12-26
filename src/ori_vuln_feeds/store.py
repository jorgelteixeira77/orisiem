"""Coleção em memória com deduplicação/fusão entre fontes.

O mesmo CVE chega do NVD (CVSS), do KEV (exploração), do EPSS
(probabilidade), do OSV e do GitHub (pacotes/faixas). A store funde
tudo num registro só, resolvendo aliases (GHSA ↔ CVE ↔ PYSEC...),
inclusive o caso-ponte em que um registro novo liga dois existentes.
Sem persistência nem rede neste MVP — exporte/importe JSON.
"""
from __future__ import annotations

import json
from datetime import datetime
from typing import Any, Iterable

from .models import ParseResult, VulnerabilityRecord
from .scoring import ExposureContext, RiskAssessment, rank_records


class VulnerabilityStore:
    """Coleção em memória que funde o mesmo CVE entre fontes."""
    def __init__(self) -> None:
        """Inicia a store vazia, com índice de aliases."""
        self._by_canonical: dict[str, VulnerabilityRecord] = {}
        self._alias_index: dict[str, str] = {}   # qualquer id -> canônico

    def __len__(self) -> int:
        """Nº de registros distintos (por ID canônico)."""
        return len(self._by_canonical)

    def __contains__(self, vuln_id: str) -> bool:
        """True se o ID ou algum alias é conhecido."""
        return str(vuln_id).strip().upper() in self._alias_index or \
            str(vuln_id).strip() in self._alias_index

    def get(self, vuln_id: str) -> VulnerabilityRecord | None:
        """Busca por CVE, GHSA ou qualquer alias conhecido."""
        text = str(vuln_id or "").strip()
        canonical = self._alias_index.get(text.upper()) or \
            self._alias_index.get(text) or \
            self._alias_index.get("GHSA-" + text[5:].lower()
                                  if text.upper().startswith("GHSA-") else text)
        return self._by_canonical.get(canonical) if canonical else None

    def all(self) -> list[VulnerabilityRecord]:
        """Todos os registros, ordenados pelo ID canônico."""
        return [self._by_canonical[k] for k in sorted(self._by_canonical)]

    def _index(self, record: VulnerabilityRecord) -> None:
        """Indexa todos os IDs do registro para o canônico."""
        for vuln_id in record.all_ids:
            self._alias_index[vuln_id] = record.canonical_id
            self._alias_index[vuln_id.upper()] = record.canonical_id

    def _reindex(self) -> None:
        """Reconstrói o índice de aliases do zero."""
        self._alias_index = {}
        for record in self._by_canonical.values():
            self._index(record)

    def add(self, record: VulnerabilityRecord) -> bool:
        """True se novo; False se fundido a registro(s) existente(s)."""
        hits: dict[str, VulnerabilityRecord] = {}
        for vuln_id in record.all_ids:
            found = self.get(vuln_id)
            if found is not None:
                hits[found.canonical_id] = found
        if not hits:
            self._by_canonical[record.canonical_id] = record
            self._index(record)
            return True
        # Funde todos os atingidos (caso-ponte) + o novo num só registro.
        merged = record
        for existing in hits.values():
            merged.merge(existing)
            self._by_canonical.pop(existing.canonical_id, None)
        # Se o canônico mudou (ex.: GHSA ganhou CVE), a chave acompanha.
        self._by_canonical[merged.canonical_id] = merged
        self._reindex()
        return False

    def add_many(self, records: Iterable[VulnerabilityRecord]) -> tuple[int, int]:
        """Devolve (novos, fundidos)."""
        new = merged = 0
        for record in records:
            if self.add(record):
                new += 1
            else:
                merged += 1
        return new, merged

    def ingest(self, result: ParseResult) -> tuple[int, int]:
        """Ingere os registros de um ParseResult; devolve (novos, fundidos)."""
        return self.add_many(result.records)

    def ranked(self, exposure: ExposureContext | str | None = None, *,
               asset_criticality: str | None = None,
               now: datetime | None = None,
               ) -> list[tuple[VulnerabilityRecord, RiskAssessment]]:
        """Registros ordenados por risco, com a avaliação de cada um."""
        return rank_records(self.all(), exposure,
                            asset_criticality=asset_criticality, now=now)

    def export_json(self) -> str:
        """Exporta todos os registros como texto JSON."""
        return json.dumps([r.to_dict() for r in self.all()],
                          ensure_ascii=False, indent=2)

    def summary(self) -> dict[str, Any]:
        """Resumo: total, KEV, cobertura EPSS/CVSS e fontes."""
        records = self.all()
        return {"total": len(records),
                "kev": sum(1 for r in records if r.kev),
                "with_epss": sum(1 for r in records if r.epss_score is not None),
                "with_cvss": sum(1 for r in records if r.cvss_score is not None),
                "sources": sorted({s for r in records for s in r.sources})}
