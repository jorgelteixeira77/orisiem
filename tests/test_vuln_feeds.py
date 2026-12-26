#!/usr/bin/env python3
"""Testes ori_vuln_feeds — conectores mock NVD/KEV/EPSS/OSV/GitHub,
normalização/fusão e score KEV+EPSS+CVSS+exposição.

Relógio fixo (determinístico), dados fictícios (.invalid), zero rede.
Rode: python3 -m unittest discover -s tests -v
"""
import copy
import json
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from ori_vuln_feeds import (  # noqa: E402
    ExposureContext, MockCisaKevConnector, MockEpssConnector,
    MockGitHubAdvisoryConnector, MockNvdConnector, MockOsvConnector,
    VulnerabilityRecord, VulnerabilityStore, VulnFeedError, cvss_v3_base_score,
    get_fixture, load_demo_store, parse_cisa_kev, parse_epss,
    parse_github_advisory, parse_nvd, parse_osv, rank_records, score_risk)
from ori_vuln_feeds.fixtures import CVE_BRANDO, CVE_CRITICO, GHSA_EXEMPLO  # noqa: E402

NOW = datetime(2026, 12, 25, tzinfo=timezone.utc)


def record(**kw):
    """VulnerabilityRecord sintético (id crítico por padrão)."""
    kw.setdefault("id", CVE_CRITICO)
    return VulnerabilityRecord(**kw)


class TestCvss(unittest.TestCase):
    """Score base CVSS v3 por vetor; v4/ausente não chutam."""
    def test_vetores_conhecidos(self):
        self.assertEqual(cvss_v3_base_score(
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), 9.8)
        self.assertEqual(cvss_v3_base_score(
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"), 10.0)
        self.assertEqual(cvss_v3_base_score(
            "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N"), 1.8)
        self.assertEqual(cvss_v3_base_score(
            "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"), 7.5)
        self.assertEqual(cvss_v3_base_score(
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"), 0.0)

    def test_v4_e_ausente_nao_chutam_e_invalido_erro(self):
        self.assertIsNone(cvss_v3_base_score(
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"))
        self.assertIsNone(cvss_v3_base_score(None))
        for bad in ("lixo", "CVSS:3.1/AV:N", "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"):
            with self.assertRaises(VulnFeedError, msg=bad):
                cvss_v3_base_score(bad)


class TestParsers(unittest.TestCase):
    """Parsers NVD/KEV/EPSS/OSV/GitHub, quarentena e referências inseguras."""
    def test_nvd_cvss_cwe_cpe_e_referencias(self):
        result = parse_nvd(get_fixture("nvd"))
        self.assertEqual((result.accepted, result.rejected), (2, 0))
        critico = result.records[0]
        self.assertEqual(critico.canonical_id, CVE_CRITICO)
        self.assertEqual(critico.cvss_score, 9.8)
        self.assertEqual(critico.cvss_severity, "critical")
        self.assertEqual(critico.cwe_ids, ["CWE-78"])
        self.assertEqual(critico.sources, ["nvd"])
        self.assertEqual(critico.affected[0].ecosystem, "cpe")
        self.assertIn("<2.4.1", critico.affected[0].vulnerable_ranges[0])
        self.assertEqual(critico.references,
                         ["https://exemplo.invalid/advisory/10001"])

    def test_nvd_prefere_v31_primary(self):
        payload = {"vulnerabilities": [{"cve": {
            "id": CVE_CRITICO, "descriptions": [{"lang": "en", "value": "x"}],
            "metrics": {
                "cvssMetricV2": [{"type": "Primary", "cvssData": {
                    "baseScore": 10.0, "vectorString": "AV:N/AC:L/Au:N/C:C/I:C/A:C"}}],
                "cvssMetricV31": [
                    {"type": "Secondary", "cvssData": {"baseScore": 5.0,
                     "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                     "baseSeverity": "MEDIUM"}},
                    {"type": "Primary", "cvssData": {"baseScore": 9.8,
                     "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                     "baseSeverity": "CRITICAL"}}]}}}]}
        self.assertEqual(parse_nvd(payload).records[0].cvss_score, 9.8)

    def test_kev_datas_ransomware_e_desconhecido(self):
        kev = parse_cisa_kev(get_fixture("cisa_kev")).records[0]
        self.assertTrue(kev.kev)
        self.assertTrue(kev.kev_ransomware)
        self.assertEqual(kev.kev_date_added.date().isoformat(), "2026-12-05")
        self.assertEqual(kev.kev_due_date.date().isoformat(), "2026-12-26")
        self.assertEqual((kev.vendor, kev.product), ("Exemplo", "Exemplo Web"))
        desconhecido = parse_cisa_kev({"vulnerabilities": [{
            "cveID": CVE_BRANDO, "knownRansomwareCampaignUse": "Unknown"}]}
        ).records[0]
        self.assertIsNone(desconhecido.kev_ransomware)

    def test_epss_json_e_csv_com_comentario(self):
        for payload in (get_fixture("epss"), get_fixture("epss_csv")):
            result = parse_epss(payload)
            self.assertEqual(result.accepted, 2)
            critico = result.records[0]
            self.assertEqual(critico.epss_score, 0.97)
            self.assertEqual(critico.epss_percentile, 0.99)
            self.assertEqual(critico.epss_date.date().isoformat(), "2026-12-25")
            self.assertEqual(critico.sources, ["epss"])

    def test_osv_score_do_vetor_faixas_e_correcao(self):
        osv = parse_osv(get_fixture("osv")).records[0]
        self.assertEqual(osv.id, GHSA_EXEMPLO)
        self.assertEqual(osv.canonical_id, CVE_CRITICO)  # alias CVE vence
        self.assertEqual(osv.cvss_score, 9.8)            # calculado do vetor
        pkg = osv.affected[0]
        self.assertEqual((pkg.ecosystem, pkg.name), ("pypi", "exemplo-web"))
        self.assertEqual(pkg.vulnerable_ranges, ["<2.4.1"])
        self.assertEqual(pkg.fixed_versions, ["2.4.1"])
        self.assertEqual(pkg.versions, ["2.4.0", "2.3.9"])
        # forma de resposta de query também entra
        self.assertEqual(parse_osv({"vulns": [get_fixture("osv")]}).accepted, 1)

    def test_github_advisory(self):
        gh = parse_github_advisory(get_fixture("github_advisory")).records[0]
        self.assertEqual(gh.id, GHSA_EXEMPLO)
        self.assertEqual(gh.cve_id, CVE_CRITICO)
        self.assertEqual(gh.cvss_score, 9.8)
        self.assertEqual(gh.cwe_ids, ["CWE-78"])
        pkg = gh.affected[0]
        self.assertEqual(pkg.ecosystem, "pypi")          # pip normalizado
        self.assertEqual(pkg.vulnerable_ranges, ["< 2.4.1"])
        self.assertEqual(pkg.fixed_versions, ["2.4.1"])
        self.assertTrue(gh.references[0].endswith(GHSA_EXEMPLO))

    def test_quarentena_e_strict(self):
        payload = {"data": [
            {"cve": CVE_CRITICO, "epss": "0.5", "percentile": "0.9"},
            {"cve": "NAO-E-CVE", "epss": "0.5", "percentile": "0.9"},
            {"cve": CVE_BRANDO, "epss": "1.5", "percentile": "0.9"},   # > 1
            {"cve": CVE_BRANDO, "epss": "alto", "percentile": "0.9"},
            "item-que-nao-e-objeto"]}
        result = parse_epss(payload)
        self.assertEqual((result.accepted, result.rejected), (1, 4))
        self.assertEqual(len(result.errors), 4)
        with self.assertRaises(VulnFeedError):
            parse_epss(payload, strict=True)
        with self.assertRaises(VulnFeedError):
            parse_nvd("{json quebrado")
        with self.assertRaises(VulnFeedError):
            parse_epss("x" * (10 * 1024 * 1024 + 1))

    def test_referencia_com_credencial_descartada(self):
        payload = copy.deepcopy(get_fixture("osv"))
        payload["references"] = [
            {"type": "WEB", "url": "https://user:pass@exemplo.invalid/x"},
            {"type": "WEB", "url": "javascript:alert(1)"},
            {"type": "WEB", "url": "https://exemplo.invalid/ok"}]
        self.assertEqual(parse_osv(payload).records[0].references,
                         ["https://exemplo.invalid/ok"])


class TestConectoresMock(unittest.TestCase):
    """Conectores mock sem rede/chave e isolamento das fixtures."""
    def test_fixture_embutida_sem_rede_nem_chave(self):
        for cls, esperado in ((MockNvdConnector, 2), (MockCisaKevConnector, 1),
                              (MockEpssConnector, 2), (MockOsvConnector, 1),
                              (MockGitHubAdvisoryConnector, 1)):
            result = cls().fetch()
            self.assertEqual(result.accepted, esperado, cls.__name__)
            self.assertEqual(result.rejected, 0, cls.__name__)

    def test_payload_proprio_e_arquivo_local_recusa_url(self):
        connector = MockEpssConnector(get_fixture("epss_csv"))
        self.assertEqual(connector.fetch().accepted, 2)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "kev.json"
            path.write_text(json.dumps(get_fixture("cisa_kev")), encoding="utf-8")
            self.assertEqual(MockCisaKevConnector.from_file(path).fetch().accepted, 1)
        with self.assertRaises(VulnFeedError):
            MockNvdConnector.from_file("https://exemplo.invalid/nvd.json")

    def test_fixture_nao_contamina_entre_chamadas(self):
        payload = get_fixture("nvd")
        payload["vulnerabilities"].clear()
        self.assertEqual(MockNvdConnector().fetch().accepted, 2)


class TestFusao(unittest.TestCase):
    """Fusão multi-fonte do mesmo CVE/GHSA e merge conservador."""
    def test_cinco_fontes_um_registro(self):
        store = load_demo_store()
        self.assertEqual(len(store), 2)
        critico = store.get(CVE_CRITICO)
        self.assertEqual(sorted(critico.sources),
                         ["cisa-kev", "epss", "github-advisory", "nvd", "osv"])
        self.assertEqual(critico.cvss_score, 9.8)
        self.assertEqual(critico.epss_score, 0.97)
        self.assertTrue(critico.kev and critico.kev_ransomware)
        self.assertIs(store.get(GHSA_EXEMPLO), critico)   # busca por alias
        self.assertIs(store.get(GHSA_EXEMPLO.upper()), critico)
        self.assertIn(CVE_BRANDO, store)
        summary = store.summary()
        self.assertEqual((summary["total"], summary["kev"]), (2, 1))
        json.loads(store.export_json())                  # serializável

    def test_ghsa_primeiro_depois_cve_reindexa(self):
        store = VulnerabilityStore()
        self.assertTrue(store.add(record(id=GHSA_EXEMPLO, sources=["osv"])))
        self.assertFalse(store.add(record(id=CVE_CRITICO, aliases=[GHSA_EXEMPLO],
                                          sources=["nvd"])))
        self.assertEqual(len(store), 1)
        self.assertEqual(store.get(GHSA_EXEMPLO).canonical_id, CVE_CRITICO)

    def test_caso_ponte_funde_dois_existentes(self):
        store = VulnerabilityStore()
        store.add(record(id=CVE_CRITICO, cvss_score=9.8, sources=["nvd"]))
        store.add(record(id=GHSA_EXEMPLO, epss_score=0.9, sources=["epss"]))
        self.assertEqual(len(store), 2)
        store.add(record(id="PYSEC-2026-1", aliases=[CVE_CRITICO, GHSA_EXEMPLO],
                         kev=True, sources=["cisa-kev"]))
        self.assertEqual(len(store), 1)
        fundido = store.get("PYSEC-2026-1")
        self.assertEqual(fundido.canonical_id, CVE_CRITICO)
        self.assertEqual((fundido.cvss_score, fundido.epss_score), (9.8, 0.9))
        self.assertTrue(fundido.kev)

    def test_merge_conservador_cvss_e_epss_recente(self):
        base = record(cvss_score=7.5, epss_score=0.10,
                      epss_date="2026-12-01", sources=["nvd"])
        base.merge(record(cvss_score=9.8, epss_score=0.05,
                          epss_date="2026-12-20", sources=["osv"]))
        self.assertEqual(base.cvss_score, 9.8)     # maior vence
        self.assertEqual(base.epss_score, 0.05)    # mais recente vence


class TestScore(unittest.TestCase):
    """Score de risco KEV+EPSS+CVSS+exposição: teto, ranking e urgência."""
    def test_demo_critico_no_topo_e_brando_embaixo(self):
        ranked = load_demo_store().ranked(
            ExposureContext("internet", "critical"), now=NOW)
        (critico, risco), (brando, risco_brando) = ranked
        self.assertEqual(critico.canonical_id, CVE_CRITICO)
        self.assertEqual(risco.score, 98.5)
        self.assertEqual((risco.band, risco.priority), ("critical", "P1"))
        self.assertEqual(risco.components, {"cvss": 34.3, "epss": 29.2,
                                            "kev": 20.0, "kev_urgency": 5.0,
                                            "exposure": 10.0})
        self.assertEqual(risco.sla_days, 1)        # prazo KEV amanhã
        self.assertEqual(brando.canonical_id, CVE_BRANDO)
        self.assertLess(risco_brando.score, 25)
        self.assertEqual(risco_brando.band, "informational")

    def test_teto_100_e_monotonicidade(self):
        maximo = record(cvss_score=10.0, epss_score=1.0, epss_percentile=1.0,
                        kev=True, kev_ransomware=True,
                        kev_due_date="2026-12-20")     # vencido
        risco = score_risk(maximo, "internet", asset_criticality="critical",
                           now=NOW)
        self.assertEqual(risco.score, 100.0)
        self.assertTrue(risco.kev_overdue)
        self.assertEqual(risco.sla_days, 1)

        base = dict(cvss_score=8.0, epss_score=0.2, epss_percentile=0.5)
        sem_kev = score_risk(record(**base), "internal", now=NOW).score
        com_kev = score_risk(record(kev=True, **base), "internal", now=NOW).score
        epss_alto = score_risk(record(cvss_score=8.0, epss_score=0.9,
                                      epss_percentile=0.99),
                               "internal", now=NOW).score
        self.assertGreater(com_kev, sem_kev)
        self.assertGreater(epss_alto, sem_kev)

    def test_exposicao_e_criticidade_ordenam(self):
        vuln = record(cvss_score=8.0, epss_score=0.5, epss_percentile=0.9)
        internet = score_risk(vuln, "internet", asset_criticality="critical",
                              now=NOW)
        interno = score_risk(vuln, "internal", asset_criticality="medium", now=NOW)
        isolado = score_risk(vuln, "isolado", asset_criticality="baixa", now=NOW)
        self.assertGreater(internet.score, interno.score)
        self.assertGreater(interno.score, isolado.score)
        self.assertEqual(isolado.components["exposure"], 0.0)
        with self.assertRaises(VulnFeedError):
            ExposureContext("lua")
        with self.assertRaises(VulnFeedError):
            ExposureContext("internet", "altissima")

    def test_dado_ausente_nao_inventa_e_sinaliza(self):
        vazio = score_risk(record(), "internal", now=NOW)
        self.assertEqual(vazio.components["cvss"], 0.0)
        self.assertEqual(vazio.components["epss"], 0.0)
        self.assertIn("cvss ausente", vazio.data_gaps)
        self.assertIn("epss ausente", vazio.data_gaps)
        so_rotulo = score_risk(record(cvss_severity="high"), "internal", now=NOW)
        self.assertEqual(so_rotulo.components["cvss"], 24.5)   # estimativa 7.0
        self.assertTrue(any("estimado" in gap for gap in so_rotulo.data_gaps))

    def test_urgencia_kev_por_prazo_e_sla(self):
        comum = dict(cvss_score=9.0, kev=True)
        vencido = score_risk(record(kev_due_date="2026-12-01", **comum),
                             "internal", now=NOW)
        perto = score_risk(record(kev_due_date="2026-12-30", **comum),
                           "internal", now=NOW)
        longe = score_risk(record(kev_due_date="2027-06-01", **comum),
                           "internal", now=NOW)
        self.assertEqual(vencido.components["kev_urgency"], 5.0)
        self.assertEqual(perto.components["kev_urgency"], 5.0)
        self.assertEqual(longe.components["kev_urgency"], 0.0)
        self.assertEqual(vencido.sla_days, 1)
        self.assertEqual(perto.sla_days, 5)
        self.assertEqual(longe.sla_days, 7)        # KEV teto de 7 dias

    def test_rank_desempate_e_bandas(self):
        registros = [record(id="CVE-2026-20003", cvss_score=5.0),
                     record(id="CVE-2026-20001", cvss_score=5.0, kev=True),
                     record(id="CVE-2026-20002", cvss_score=9.0, epss_score=0.9,
                            epss_percentile=0.99)]
        ordem = [r.canonical_id for r, _ in rank_records(registros, "internal",
                                                         now=NOW)]
        self.assertEqual(ordem, ["CVE-2026-20002", "CVE-2026-20001",
                                 "CVE-2026-20003"])
        medio = score_risk(record(cvss_score=7.0, epss_score=0.4,
                                  epss_percentile=0.8), "internet", now=NOW)
        self.assertIn(medio.band, ("medium", "high"))
        self.assertTrue(medio.reasons)


if __name__ == "__main__":
    unittest.main()
