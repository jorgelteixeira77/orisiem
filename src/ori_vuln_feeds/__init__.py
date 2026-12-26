"""ORI SIEM — feeds de vulnerabilidade (mock/fixture, sem rede/chave).

Conectores NVD, CISA KEV, EPSS, OSV e GitHub Advisory com normalização
para um registro único, fusão entre fontes e score de risco explicável
(KEV + EPSS + CVSS + exposição). Ver ``README.md`` deste pacote.
"""
from .connectors import (ALL_MOCK_CONNECTORS, CisaKevFixtureConnector,
                         EpssFixtureConnector, FixtureConnector,
                         GitHubAdvisoryFixtureConnector, MockCisaKevConnector,
                         MockEpssConnector, MockGitHubAdvisoryConnector,
                         MockNvdConnector, MockOsvConnector,
                         NvdFixtureConnector, OsvFixtureConnector, parse_cisa_kev,
                         parse_epss, parse_github_advisory, parse_nvd, parse_osv)
from .cvss import cvss_v3_base_score, parse_cvss_vector
from .fixtures import FIXTURES, get_fixture, load_demo_store
from .models import (AffectedPackage, ParseResult, VulnerabilityRecord,
                     VulnFeedError, is_cve_id, is_ghsa_id, normalize_id)
from .scoring import ExposureContext, RiskAssessment, rank_records, score_risk
from .store import VulnerabilityStore

__version__ = "0.1.0"
__all__ = [
    "ALL_MOCK_CONNECTORS", "AffectedPackage", "CisaKevFixtureConnector",
    "EpssFixtureConnector", "ExposureContext", "FIXTURES", "FixtureConnector",
    "GitHubAdvisoryFixtureConnector", "MockCisaKevConnector",
    "MockEpssConnector", "MockGitHubAdvisoryConnector", "MockNvdConnector",
    "MockOsvConnector", "NvdFixtureConnector", "OsvFixtureConnector",
    "ParseResult", "RiskAssessment", "VulnerabilityRecord",
    "VulnerabilityStore", "VulnFeedError", "cvss_v3_base_score", "get_fixture",
    "is_cve_id", "is_ghsa_id", "load_demo_store", "normalize_id", "parse_cisa_kev",
    "parse_cvss_vector", "parse_epss", "parse_github_advisory", "parse_nvd",
    "parse_osv", "rank_records", "score_risk",
]
