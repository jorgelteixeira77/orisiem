"""Fixtures sintéticas no formato real de cada fonte (sem rede/chave).

Dados FICTÍCIOS (produto "exemplo-web", domínios ``.invalid``) só com a
forma dos payloads públicos: NVD API 2.0, catálogo CISA KEV, EPSS,
OSV e GitHub Advisory. O mesmo CVE fictício aparece nas cinco fontes
para demonstrar/testar a fusão; um segundo, brando, serve de contraste.
"""
from __future__ import annotations

import copy
from typing import Any

from .models import VulnFeedError
from .store import VulnerabilityStore

CVE_CRITICO = "CVE-2026-10001"     # fictício
CVE_BRANDO = "CVE-2026-10002"      # fictício
GHSA_EXEMPLO = "GHSA-abcd-efgh-ijkl"  # fictício
VECTOR_CRITICO = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"   # 9.8
VECTOR_BRANDO = "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N"    # 1.8

NVD_FIXTURE: dict[str, Any] = {
    "resultsPerPage": 2, "totalResults": 2,
    "vulnerabilities": [
        {"cve": {
            "id": CVE_CRITICO, "sourceIdentifier": "exemplo@invalid",
            "published": "2026-12-01T00:00:00.000",
            "lastModified": "2026-12-10T00:00:00.000", "vulnStatus": "Analyzed",
            "descriptions": [{"lang": "en", "value":
                              "Exemplo Web before 2.4.1 allows remote attackers "
                              "to execute arbitrary code via a crafted request "
                              "(synthetic fixture)."}],
            "metrics": {"cvssMetricV31": [{
                "source": "exemplo@invalid", "type": "Primary",
                "cvssData": {"version": "3.1", "vectorString": VECTOR_CRITICO,
                             "baseScore": 9.8, "baseSeverity": "CRITICAL"}}]},
            "weaknesses": [{"source": "exemplo@invalid", "type": "Primary",
                            "description": [{"lang": "en", "value": "CWE-78"}]}],
            "configurations": [{"nodes": [{"operator": "OR", "negate": False,
                                           "cpeMatch": [{
                                               "vulnerable": True,
                                               "criteria": "cpe:2.3:a:exemplo:exemplo-web:*:*:*:*:*:*:*:*",
                                               "versionEndExcluding": "2.4.1"}]}]}],
            "references": [{"url": "https://exemplo.invalid/advisory/10001",
                            "source": "exemplo@invalid"}],
        }},
        {"cve": {
            "id": CVE_BRANDO, "published": "2026-12-02T00:00:00.000",
            "lastModified": "2026-12-02T00:00:00.000", "vulnStatus": "Analyzed",
            "descriptions": [{"lang": "en", "value":
                              "Exemplo Web minor local information disclosure "
                              "(synthetic fixture)."}],
            "metrics": {"cvssMetricV31": [{
                "source": "exemplo@invalid", "type": "Primary",
                "cvssData": {"version": "3.1", "vectorString": VECTOR_BRANDO,
                             "baseScore": 1.8, "baseSeverity": "LOW"}}]},
            "weaknesses": [], "configurations": [], "references": [],
        }},
    ],
}

CISA_KEV_FIXTURE: dict[str, Any] = {
    "title": "CISA Catalog of Known Exploited Vulnerabilities (fixture)",
    "catalogVersion": "2026.12.01", "dateReleased": "2026-12-15T00:00:00.000Z",
    "count": 1,
    "vulnerabilities": [{
        "cveID": CVE_CRITICO, "vendorProject": "Exemplo", "product": "Exemplo Web",
        "vulnerabilityName": "Exemplo Web Remote Code Execution Vulnerability",
        "dateAdded": "2026-12-05", "shortDescription":
            "Exemplo Web allows remote code execution (synthetic fixture).",
        "requiredAction": "Apply vendor mitigations or discontinue use.",
        "dueDate": "2026-12-26", "knownRansomwareCampaignUse": "Known",
        "notes": "https://exemplo.invalid/advisory/10001",
    }],
}

EPSS_FIXTURE: dict[str, Any] = {
    "status": "OK", "status-code": 200, "version": "1.0", "access": "public",
    "total": 2, "offset": 0, "limit": 100,
    "data": [
        {"cve": CVE_CRITICO, "epss": "0.97000", "percentile": "0.99000",
         "date": "2026-12-25"},
        {"cve": CVE_BRANDO, "epss": "0.00100", "percentile": "0.10000",
         "date": "2026-12-25"},
    ],
}

EPSS_CSV_FIXTURE = (
    "#model_version:v2025.03.14,score_date:2026-12-25T00:00:00+0000\n"
    "cve,epss,percentile\n"
    f"{CVE_CRITICO},0.97000,0.99000\n"
    f"{CVE_BRANDO},0.00100,0.10000\n"
)

OSV_FIXTURE: dict[str, Any] = {
    "id": GHSA_EXEMPLO, "aliases": [CVE_CRITICO],
    "summary": "Exemplo Web remote code execution (synthetic fixture)",
    "details": "Crafted request leads to remote code execution. "
               "Upgrade to 2.4.1 (synthetic fixture).",
    "published": "2026-12-01T00:00:00Z", "modified": "2026-12-10T00:00:00Z",
    "severity": [{"type": "CVSS_V3", "score": VECTOR_CRITICO}],
    "affected": [{
        "package": {"ecosystem": "PyPI", "name": "exemplo-web",
                    "purl": "pkg:pypi/exemplo-web"},
        "ranges": [{"type": "ECOSYSTEM",
                    "events": [{"introduced": "0"}, {"fixed": "2.4.1"}]}],
        "versions": ["2.4.0", "2.3.9"],
    }],
    "references": [{"type": "ADVISORY",
                    "url": "https://exemplo.invalid/advisory/10001"}],
    "database_specific": {"severity": "CRITICAL", "cwe_ids": ["CWE-78"]},
}

GITHUB_ADVISORY_FIXTURE: list[dict[str, Any]] = [{
    "ghsa_id": GHSA_EXEMPLO, "cve_id": CVE_CRITICO,
    "html_url": "https://exemplo.invalid/advisories/" + GHSA_EXEMPLO,
    "summary": "Exemplo Web remote code execution (synthetic fixture)",
    "description": "Crafted request leads to remote code execution "
                   "(synthetic fixture).",
    "severity": "critical",
    "published_at": "2026-12-01T00:00:00Z", "updated_at": "2026-12-10T00:00:00Z",
    "cvss": {"vector_string": VECTOR_CRITICO, "score": 9.8},
    "cwes": [{"cwe_id": "CWE-78", "name": "OS Command Injection"}],
    "vulnerabilities": [{
        "package": {"ecosystem": "pip", "name": "exemplo-web"},
        "vulnerable_version_range": "< 2.4.1",
        "first_patched_version": "2.4.1",
    }],
    "references": ["https://exemplo.invalid/advisory/10001"],
}]

FIXTURES: dict[str, Any] = {
    "nvd": NVD_FIXTURE,
    "cisa_kev": CISA_KEV_FIXTURE,
    "epss": EPSS_FIXTURE,
    "epss_csv": EPSS_CSV_FIXTURE,
    "osv": OSV_FIXTURE,
    "github_advisory": GITHUB_ADVISORY_FIXTURE,
}


def get_fixture(name: str) -> Any:
    """Cópia profunda da fixture (quem chama pode mutar sem contaminar)."""
    if name not in FIXTURES:
        raise VulnFeedError(f"fixture desconhecida: {name!r} "
                            f"(disponíveis: {sorted(FIXTURES)})")
    return copy.deepcopy(FIXTURES[name])


def load_demo_store() -> VulnerabilityStore:
    """Store com as 5 fixtures fundidas (2 CVEs fictícios). Sem rede."""
    from .connectors import ALL_MOCK_CONNECTORS  # tardio: evita ciclo
    store = VulnerabilityStore()
    for connector_cls in ALL_MOCK_CONNECTORS:
        store.ingest(connector_cls().fetch())
    return store
