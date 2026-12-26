#!/usr/bin/env python3
"""QA2 — integração/erro/CLI faltantes: ori_api_cli x CTI x vuln.

Somente dados sintéticos (RFC 5737, .invalid, fixtures mock, relógio
fixo), zero rede. Casos que expõem defeito confirmado estão marcados
``@unittest.expectedFailure`` com o comportamento desejado no assert:
a suíte fica verde hoje e o teste passa a falhar (unexpected success)
quando o defeito for corrigido, obrigando a remover a marca.
Rode: python3 -m unittest tests.test_qa_api_integration_quality -v
"""
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from ori_api_cli import ApiError, OriApi, calcular_score, parse_momento  # noqa: E402
from ori_api_cli.cli import construir_parser, main  # noqa: E402
from ori_api_cli.fixtures import (  # noqa: E402
    AGORA_FIXTURE, alerta_sintetico, iocs_csv_sinteticos,
    iocs_json_sinteticos)
from ori_cti_connectors import fetch_all_mock, ingest_into_store  # noqa: E402
from ori_cti_connectors import parse_payload  # noqa: E402
from ori_vuln_feeds import load_demo_store, score_risk  # noqa: E402

AGORA_ISO = "2026-12-25T21:00:00Z"


def run_cli(argv, stdin_text=""):
    """Roda a CLI em processo; retorna (código, stdout, stderr)."""
    out, err = io.StringIO(), io.StringIO()
    code = main(argv, stdout=out, stderr=err, stdin=io.StringIO(stdin_text))
    return code, out.getvalue(), err.getvalue()


class TestIntegracaoCtiApi(unittest.TestCase):
    """Ponte CTI -> API: hoje só via ingest_into_store(api.store)."""

    def test_fetch_all_mock_ingere_e_enriquece(self):
        resultado = fetch_all_mock(now=AGORA_FIXTURE)
        api = OriApi()
        entregues = ingest_into_store(resultado, api.store, now=AGORA_FIXTURE)
        self.assertEqual(entregues, len(resultado.iocs))
        self.assertEqual(len(api.store), len(resultado.iocs))
        # IP sintético presente em 4 provedores casa com o alerta fixture
        ori = api.enriquecer_alerta(alerta_sintetico(),
                                    agora=AGORA_FIXTURE)["ori"]
        ip = [m for m in ori["matches"] if m["value"] == "203.0.113.10"]
        self.assertEqual(len(ip), 1)
        self.assertEqual(sorted(ip[0]["sources"]),
                         ["abuseipdb", "misp", "opencti", "threatfox"])
        feeds = api.listar_feeds(agora=AGORA_FIXTURE)
        self.assertEqual(feeds["total_feeds"], 7)
        self.assertEqual(feeds["total_indicadores"], len(resultado.iocs))

    def test_parse_payload_um_provedor_e_rejeitados_nao_derrubam(self):
        resultado = fetch_all_mock(now=AGORA_FIXTURE)
        self.assertGreater(resultado.rejected + resultado.skipped, 0)
        api = OriApi()
        ingest_into_store(resultado, api.store, now=AGORA_FIXTURE)
        self.assertGreater(len(api.store), 0)  # quarentena não zerou a API
        unico = parse_payload("threatfox", {"query_status": "ok", "data": [
            {"ioc": "192.0.2.55:443", "ioc_type": "ip:port",
             "confidence_level": 90}]}, now=AGORA_FIXTURE)
        api2 = OriApi()
        ingest_into_store(unico, api2.store, now=AGORA_FIXTURE)
        alerta = {"severity": "high",
                  "context": {"source.ip": "192.0.2.55"}}
        self.assertEqual(api2.enriquecer_alerta(
            alerta, agora=AGORA_FIXTURE)["ori"]["total_matches"], 1)

    @unittest.expectedFailure
    def test_to_record_roundtrip_preserva_fontes(self):
        # DEFEITO: NormalizedIOC.to_record() junta fontes multi-provedor
        # em "misp+opencti"; reimportar via API cria feeds fictícios com
        # '+' e perde a confiança por fonte (usar ingest_into_store).
        resultado = fetch_all_mock(now=AGORA_FIXTURE)
        api = OriApi()
        r = api.importar_texto(
            json.dumps([i.to_record() for i in resultado.iocs]),
            formato="json", agora=AGORA_FIXTURE)
        self.assertFalse(any("+" in f for f in r["fontes"]), r["fontes"])
        self.assertEqual(r["fontes"], sorted(
            {s for i in resultado.iocs for s in i.sources}))

    @unittest.expectedFailure
    def test_exportar_e_reimportar_preserva_fontes(self):
        # DEFEITO: exportar_indicadores() emite sources/confidence_by_
        # source, mas importar_texto ignora ambos -> tudo vira "entrada".
        api = OriApi()
        api.importar_texto(json.dumps(iocs_json_sinteticos()),
                           formato="json", agora=AGORA_FIXTURE)
        api.importar_texto(iocs_csv_sinteticos(), formato="csv",
                           agora=AGORA_FIXTURE)
        api2 = OriApi()
        r = api2.importar_texto(json.dumps(api.exportar_indicadores()),
                                formato="json", agora=AGORA_FIXTURE)
        self.assertEqual(r["total_indicadores"], 6)
        self.assertEqual(r["fontes"],
                         ["feed-sintetico-a", "feed-sintetico-b"])


class TestIntegracaoVulnApi(unittest.TestCase):
    """Vuln não tem ponte p/ API/CLI: só conversão manual do chamador."""

    def test_registro_vuln_convertido_manualmente_pontua(self):
        store = load_demo_store()
        topo = store.ranked()[0][0]
        self.assertEqual(score_risk(topo).band, "critical")
        # Ponte manual mínima: cvss_severity -> severity do alerta
        alerta = {**topo.to_dict(), "severity": topo.cvss_severity,
                  "context": {"vulnerability.id": topo.canonical_id}}
        score = calcular_score(alerta)
        self.assertEqual(score["componentes"]["severidade_base"], 65.0)

    @unittest.expectedFailure
    def test_registro_vuln_cru_nao_e_informational(self):
        # LACUNA: dict de VulnerabilityRecord (CVSS 9.8, KEV, EPSS .97)
        # sem 'severity' cai na base neutra 15/informational; a API não
        # lê cvss_severity/kev/epss. Desejado: faixa alta ou erro claro.
        topo = load_demo_store().ranked()[0][0]
        self.assertIn(calcular_score(topo.to_dict())["faixa"],
                      ("high", "critical"))

    def test_cli_sem_subcomando_vuln(self):
        with self.assertRaises(SystemExit) as ctx:
            construir_parser().parse_args(["vuln"])
        self.assertEqual(ctx.exception.code, 2)


class TestErrosApi(unittest.TestCase):
    """Erros de API/uso viram ApiError (momento, tipos, importação)."""
    def test_parse_momento_variantes(self):
        self.assertIsNone(parse_momento(None))
        self.assertIsNone(parse_momento("  "))
        self.assertEqual(parse_momento(1766700000),
                         parse_momento(1766700000000))  # s == ms
        self.assertEqual(parse_momento("2026-12-25T21:00:00").hour, 21)
        self.assertEqual(parse_momento("2026-12-25T18:00:00-03:00"),
                         parse_momento("2026-12-25T21:00:00Z"))
        for ruim in (True, [], {}, "ontem"):
            with self.assertRaises(ApiError, msg=repr(ruim)):
                parse_momento(ruim)

    @unittest.expectedFailure
    def test_parse_momento_epoch_absurdo_e_apierror(self):
        # DEFEITO: epoch gigante vaza OSError, não ApiError (CLI só
        # trata ApiError/OSError no main; chamador da API quebra).
        with self.assertRaises(ApiError):
            parse_momento(10 ** 20)

    @unittest.expectedFailure
    def test_importar_texto_tipo_errado_e_apierror(self):
        # DEFEITO: bytes/None vazam TypeError/AttributeError.
        with self.assertRaises(ApiError):
            OriApi().importar_texto(b"[]")
        with self.assertRaises(ApiError):
            OriApi().importar_texto(None)

    def test_importar_erros_de_uso(self):
        with self.assertRaises(ApiError):
            OriApi().importar_arquivos([])
        with self.assertRaises(ApiError):  # formato é case-sensitive
            OriApi().importar_texto("[]", formato="JSON")
        with self.assertRaises(ApiError):  # '-' é só da CLI
            OriApi().importar_arquivos(["-"])
        for ruim in (-1, 101, float("nan"), float("inf")):
            with self.assertRaises(ApiError, msg=str(ruim)):
                OriApi(min_confianca=ruim)

    def test_reimportar_mesmo_lote_e_idempotente(self):
        api = OriApi()
        for _ in range(2):
            r = api.importar_texto(json.dumps(iocs_json_sinteticos()),
                                   formato="json", agora=AGORA_FIXTURE)
        self.assertEqual(r["total_indicadores"], 3)


class TestScoreLimitesEEntradasHostis(unittest.TestCase):
    """Fronteiras de faixa do score e matches/fontes hostis sem quebrar."""
    def test_fronteiras_exatas_de_faixa(self):
        casos = [("low", 40, 20.0, "low"), ("medium", 60, 40.0, "medium"),
                 ("high", 80, 65.0, "high"),
                 ("critical", 80, 85.0, "critical"),
                 ("informational", 59, 19.8, "informational")]
        for sev, conf, esperado, faixa in casos:
            s = calcular_score({"severity": sev}, [{
                "type": "ipv4", "effective_confidence": conf,
                "sources": ["feed-sintetico-a"]}])
            self.assertEqual((s["score"], s["faixa"]), (esperado, faixa))

    def test_matches_hostis_sem_quebrar(self):
        with self.assertRaises(ApiError):
            calcular_score({"severity": "low"}, "abc")
        s = calcular_score({"severity": 5})  # severidade numérica: neutra
        self.assertEqual(s["componentes"]["severidade_base"], 15.0)
        s = calcular_score({"severity": "low", "ori": {"matches": "x"}})
        self.assertEqual(s["matches_considerados"], 0)  # não-lista ignora

    @unittest.expectedFailure
    def test_sources_como_string_nao_vira_feeds_por_caractere(self):
        # DEFEITO: sources="feed-a" é iterado caractere a caractere ->
        # 5 feeds fictícios e +6 de corroboração indevidos.
        s = calcular_score({"severity": "low"}, [{
            "type": "ipv4", "effective_confidence": 90,
            "sources": "feed-a"}])
        self.assertEqual(s["feeds"], ["feed-a"])
        self.assertEqual(s["componentes"]["corroboracao"], 0.0)

    @unittest.expectedFailure
    def test_confianca_nan_nao_vira_maxima(self):
        # DEFEITO: min(100, max(0, nan)) == 100 -> match NaN pontua 25.
        s = calcular_score({"severity": "low"}, [{
            "type": "ipv4", "effective_confidence": float("nan"),
            "sources": ["feed-sintetico-a"]}])
        self.assertEqual(s["componentes"]["ioc"], 0.0)


class TestEnriquecerLimites(unittest.TestCase):
    """Limites do enriquecimento: confiança mínima, revogados, precedência."""
    def _api_um_ip(self, conf=90, **extra):
        """OriApi com um único IOC de IP p/ testes de fronteira."""
        api = OriApi(min_confianca=50)
        api.importar_texto(json.dumps([{
            "type": "ipv4", "value": "203.0.113.10", "confidence": conf,
            "source": "feed-sintetico-a", **extra}]),
            formato="json", agora=AGORA_FIXTURE)
        return api

    def test_min_confianca_fronteira_inclusiva(self):
        for conf, esperado in ((49.9, 0), (50, 1), (50.1, 1)):
            ori = self._api_um_ip(conf).enriquecer_alerta(
                alerta_sintetico(), agora=AGORA_FIXTURE)["ori"]
            self.assertEqual(ori["total_matches"], esperado, conf)

    def test_revogado_nao_casa_mas_aparece_nos_feeds(self):
        api = self._api_um_ip(revoked=True)
        ori = api.enriquecer_alerta(alerta_sintetico(),
                                    agora=AGORA_FIXTURE)["ori"]
        self.assertEqual(ori["total_matches"], 0)
        feed = api.listar_feeds(agora=AGORA_FIXTURE)["feeds"][0]
        self.assertEqual((feed["ativos"], feed["revogados"]), (0, 1))
        self.assertIsNone(feed["proxima_expiracao"])

    def test_precedencia_contexto_e_conteineres(self):
        api = self._api_um_ip()
        alerta = {"severity": "low", "source.ip": "192.0.2.1",
                  "context": {"source.ip": "203.0.113.10"}}
        self.assertEqual(api.enriquecer_alerta(
            alerta, agora=AGORA_FIXTURE)["ori"]["total_matches"], 1)
        for chave in ("group_key", "fields", "event", "evento"):
            alerta = {"severidade": "alta",
                      chave: {"source.ip": "203.0.113.10"}}
            self.assertEqual(api.enriquecer_alerta(
                alerta, agora=AGORA_FIXTURE)["ori"]["total_matches"], 1,
                chave)

    def test_reenriquecer_sem_ioc_descarta_matches_antigos(self):
        # Caracterização: bloco ori é substituído; sem IOCs carregados
        # os matches anteriores somem (calcular_score os reaproveita).
        enriquecido = self._api_um_ip().enriquecer_alerta(
            alerta_sintetico(), agora=AGORA_FIXTURE)
        de_novo = OriApi().enriquecer_alerta(enriquecido,
                                             agora=AGORA_FIXTURE)
        self.assertEqual(de_novo["ori"]["total_matches"], 0)
        self.assertGreater(calcular_score(enriquecido)["score"],
                           de_novo["ori"]["score"]["score"])

    def test_carimbo_quebrado_cai_para_relogio_sem_quebrar(self):
        alerta = {**alerta_sintetico(), "created_at": "não-é-data"}
        ori = self._api_um_ip().enriquecer_alerta(alerta)["ori"]
        self.assertTrue(parse_momento(ori["enriquecido_em"]))


class TestCliErrosEIntegracao(unittest.TestCase):
    """CLI: erros com código 2, aliases/versão, BOM, saída em arquivo."""
    def test_agora_e_min_confianca_invalidos_codigo_2(self):
        code, _, err = run_cli(["listar-feeds", "--ioc", "x.json",
                                "--agora", "ontem"])
        self.assertEqual(code, 2)
        self.assertIn("erro:", err)
        for valor in ("nan", "inf", "101", "-1"):
            code, _, err = run_cli(
                ["importar-ioc", "-", "--min-confianca", valor],
                stdin_text='[{"type":"ipv4","value":"203.0.113.10"}]')
            self.assertEqual(code, 2, valor)

    def test_stdin_duplo_alerta_e_ioc_codigo_2(self):
        # '-' nos dois papéis: stdin é consumido pelo alerta e o IOC
        # vem vazio; erro claro seria melhor, mas nunca sucesso falso.
        code, out, err = run_cli(
            ["enriquecer-alerta", "-", "--ioc", "-", "--agora", AGORA_ISO],
            stdin_text=json.dumps(alerta_sintetico()))
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("erro:", err)

    def test_aliases_e_versao(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "iocs.json"
            p.write_text(json.dumps(iocs_json_sinteticos()))
            for alias in ("feeds", "listar-feeds"):
                code, out, _ = run_cli([alias, "--ioc", str(p),
                                        "--agora", AGORA_ISO])
                self.assertEqual((code, json.loads(out)["total_feeds"]),
                                 (0, 2), alias)
        with self.assertRaises(SystemExit) as ctx:
            main(["--versao"], stdout=io.StringIO(), stderr=io.StringIO(),
                 stdin=io.StringIO(""))
        self.assertEqual(ctx.exception.code, 0)

    def test_fonte_padrao_jsonl_e_diretorio(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "iocs.jsonl"
            p.write_text('{"type":"ipv4","value":"203.0.113.10",'
                         '"confidence":90}\n')
            code, out, _ = run_cli(["importar-ioc", str(p),
                                    "--fonte-padrao", "feed-x",
                                    "--agora", AGORA_ISO])
            self.assertEqual((code, json.loads(out)["fontes"]),
                             (0, ["feed-x"]))
            code, _, err = run_cli(["importar-ioc", tmp])
            self.assertEqual(code, 2)
            self.assertIn("erro:", err)

    @unittest.expectedFailure
    def test_extensao_jsonl_rotula_formato_jsonl(self):
        # DEFEITO menor: arquivo .jsonl é importado certo, mas o resumo
        # rotula formato="json" (detecção por sufixo ignora jsonl).
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "iocs.jsonl"
            p.write_text('{"type":"ipv4","value":"203.0.113.10",'
                         '"confidence":90}\n')
            code, out, _ = run_cli(["importar-ioc", str(p),
                                    "--agora", AGORA_ISO])
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out)["arquivos"][0]["formato"],
                             "jsonl")

    @unittest.expectedFailure
    def test_arquivo_json_com_bom_utf8_importa(self):
        # DEFEITO: BOM UTF-8 (comum em exportação Windows) faz o único
        # registro ser rejeitado; ler com utf-8-sig resolveria.
        with tempfile.TemporaryDirectory() as tmp:
            bom = Path(tmp) / "bom.json"
            bom.write_bytes(b'\xef\xbb\xbf[{"type":"ipv4",'
                            b'"value":"203.0.113.10","confidence":90}]')
            code, out, _ = run_cli(["importar-ioc", str(bom),
                                    "--agora", AGORA_ISO])
            self.assertEqual((code, json.loads(out)["aceitos"]), (0, 1))

    def test_saida_para_diretorio_codigo_2_sem_meio_arquivo(self):
        with tempfile.TemporaryDirectory() as tmp:
            code, out, err = run_cli(
                ["importar-ioc", "-", "--saida", tmp],
                stdin_text='[{"type":"ipv4","value":"203.0.113.10"}]')
            self.assertEqual(code, 2)
            self.assertIn("erro:", err)
            self.assertEqual(list(Path(tmp).glob("*.tmp")), [])

    def test_enriquecer_e_score_avisam_ioc_rejeitado(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.json"
            bad.write_text('[{"type":"ipv4","value":"999.1.1.1"}]')
            alerta = Path(tmp) / "alerta.json"
            alerta.write_text(json.dumps(alerta_sintetico()))
            code, out, _ = run_cli(["enriquecer-alerta", str(alerta),
                                    "--ioc", str(bad),
                                    "--agora", AGORA_ISO])
            self.assertEqual(code, 0)
            avisos = json.loads(out)["ori"]["avisos"]
            self.assertTrue(any("rejeitado" in a for a in avisos), avisos)
            code, out, _ = run_cli(["calcular-score", str(alerta),
                                    "--ioc", str(bad),
                                    "--agora", AGORA_ISO])
            self.assertEqual(code, 0)
            self.assertTrue(any("rejeitado" in a
                                for a in json.loads(out)["avisos"]))

    def test_importar_stdin_mais_arquivo_num_resumo(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "iocs.json"
            p.write_text(json.dumps(iocs_json_sinteticos()))
            code, out, _ = run_cli(
                ["importar-ioc", str(p), "-", "--formato-entrada", "json",
                 "--agora", AGORA_ISO],
                stdin_text='[{"type":"ipv4","value":"192.0.2.9",'
                           '"confidence":80,"source":"feed-stdin"}]')
            r = json.loads(out)
            self.assertEqual(code, 0)
            self.assertEqual(r["total_indicadores"], 4)
            self.assertIn("feed-stdin", r["fontes"])


if __name__ == "__main__":
    unittest.main()
