#!/usr/bin/env python3
"""Testes ORI API/CLI — importar IOC JSON/CSV, enriquecer, score, feeds.

Só fixtures sintéticas (RFC 5737, .invalid, relógio fixo), zero rede.
Rode: python3 -m unittest discover -s tests -v
"""
import copy
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from ori_api_cli import ApiError, OriApi, calcular_score  # noqa: E402
from ori_api_cli import enriquecer_alerta as enriquecer_fn  # noqa: E402
from ori_api_cli import listar_feeds as listar_feeds_fn  # noqa: E402
from ori_api_cli.cli import main  # noqa: E402
from ori_api_cli.fixtures import (  # noqa: E402
    AGORA_FIXTURE, alerta_sem_match_sintetico, alerta_sintetico,
    iocs_csv_sinteticos, iocs_json_sinteticos)

AGORA_ISO = "2026-12-25T21:00:00Z"
ROOT = Path(__file__).resolve().parents[1]


def api_com_fixtures(**kw):
    """OriApi já populada com as fixtures IOC JSON+CSV no relógio fixo."""
    api = OriApi(**kw)
    api.importar_texto(json.dumps(iocs_json_sinteticos()), formato="json",
                       agora=AGORA_FIXTURE)
    api.importar_texto(iocs_csv_sinteticos(), formato="csv",
                       agora=AGORA_FIXTURE)
    return api


class TestFixtures(unittest.TestCase):
    """Fixtures sintéticas: faixas seguras e cópias independentes."""
    def test_sinteticas_e_copias_independentes(self):
        iocs = iocs_json_sinteticos()
        self.assertTrue(all(
            r["value"].startswith(("203.0.113.", "198.51.100.", "192.0.2."))
            or ".invalid" in r["value"] or len(r["value"]) == 64
            for r in iocs))
        iocs[0]["value"] = "mutado"
        self.assertNotEqual(iocs_json_sinteticos()[0]["value"], "mutado")
        alerta = alerta_sintetico()
        alerta["context"]["source.ip"] = "mutado"
        self.assertEqual(alerta_sintetico()["context"]["source.ip"],
                         "203.0.113.10")


class TestImportar(unittest.TestCase):
    """Importação JSON/CSV: dedupe entre feeds, inválidos em quarentena, erros de uso."""
    def test_json_dedupe_entre_feeds(self):
        api = OriApi()
        r = api.importar_texto(json.dumps(iocs_json_sinteticos()),
                               formato="json", agora=AGORA_FIXTURE)
        # 4 registros, IP repetido em 2 feeds -> 3 distintos, 1 fundido
        self.assertEqual((r["aceitos"], r["fundidos"], r["rejeitados"]),
                         (3, 1, 0))
        self.assertEqual(r["total_indicadores"], 3)
        self.assertEqual(r["fontes"],
                         ["feed-sintetico-a", "feed-sintetico-b"])
        ip = next(i for i in r["indicadores"] if i["type"] == "ipv4")
        self.assertEqual(ip["confidence"], 98.0)  # OU de 90 e 80

    def test_csv_e_auto_deteccao(self):
        api = OriApi()
        r = api.importar_texto(iocs_csv_sinteticos(), agora=AGORA_FIXTURE)
        self.assertEqual(r["arquivos"][0]["formato"], "csv")
        self.assertEqual((r["aceitos"], r["rejeitados"]), (3, 0))
        r2 = OriApi().importar_texto('{"type":"ipv4","value":"192.0.2.9"}',
                                     agora=AGORA_FIXTURE)
        self.assertEqual(r2["arquivos"][0]["formato"], "json")

    def test_arquivos_json_e_csv_juntos(self):
        with tempfile.TemporaryDirectory() as tmp:
            pj = Path(tmp) / "iocs.json"
            pc = Path(tmp) / "iocs.csv"
            pj.write_text(json.dumps(iocs_json_sinteticos()))
            pc.write_text(iocs_csv_sinteticos())
            r = OriApi().importar_arquivos([pj, pc], agora=AGORA_FIXTURE)
        self.assertEqual([a["formato"] for a in r["arquivos"]],
                         ["json", "csv"])
        self.assertEqual(r["total_indicadores"], 6)
        self.assertEqual(r["rejeitados"], 0)

    def test_invalido_conta_sem_derrubar(self):
        api = OriApi()
        r = api.importar_texto(json.dumps([
            {"type": "ipv4", "value": "203.0.113.10", "confidence": 90},
            {"type": "ipv4", "value": "999.1.1.1"},
            "não-objeto",
        ]), formato="json", agora=AGORA_FIXTURE)
        self.assertEqual((r["aceitos"], r["rejeitados"]), (1, 2))
        self.assertEqual(len(r["arquivos"][0]["errors"]), 2)

    def test_url_ausente_e_vazio_recusados(self):
        api = OriApi()
        with self.assertRaises(ApiError):
            api.importar_arquivos(["https://feed.example.invalid/iocs.json"])
        with self.assertRaises(ApiError):
            api.importar_arquivos(["/nao/existe/iocs.json"])
        with self.assertRaises(ApiError):
            api.importar_texto("   ", formato="json")
        with self.assertRaises(ApiError):
            api.importar_texto("x", formato="xml")
        with self.assertRaises(ApiError):
            OriApi(min_confianca=101)


class TestEnriquecer(unittest.TestCase):
    """Enriquecimento de alerta com matches de IOC, expiração e avisos."""
    def test_match_ip_e_dominio_no_contexto(self):
        api = api_com_fixtures()
        original = alerta_sintetico()
        copia = copy.deepcopy(original)
        r = api.enriquecer_alerta(original, agora=AGORA_FIXTURE)
        self.assertEqual(original, copia)          # entrada intacta
        self.assertNotIn("ori", original)
        ori = r["ori"]
        self.assertEqual(ori["total_matches"], 2)
        self.assertEqual({m["type"] for m in ori["matches"]},
                         {"ipv4", "domain"})
        self.assertEqual(ori["feeds"],
                         ["feed-sintetico-a", "feed-sintetico-b"])
        self.assertEqual(r["severity"], "high")    # original preservada
        self.assertEqual(ori["severidade_sugerida"], ori["score"]["faixa"])
        self.assertEqual(ori["avisos"], [])

    def test_sem_match_e_sem_ioc_avisam(self):
        api = api_com_fixtures()
        r = api.enriquecer_alerta(alerta_sem_match_sintetico(),
                                  agora=AGORA_FIXTURE)
        self.assertEqual(r["ori"]["total_matches"], 0)
        self.assertTrue(any("nenhum IOC casou" in a
                            for a in r["ori"]["avisos"]))
        r2 = OriApi().enriquecer_alerta(alerta_sintetico(),
                                        agora=AGORA_FIXTURE)
        self.assertTrue(any("nenhum IOC carregado" in a
                            for a in r2["ori"]["avisos"]))

    def test_carimbo_do_alerta_e_expiracao(self):
        api = OriApi()
        api.importar_texto(json.dumps([
            {"type": "ipv4", "value": "203.0.113.10", "confidence": 90,
             "valid_until": "2026-12-26T00:00:00Z"}]),
            formato="json", agora=AGORA_FIXTURE)
        alerta = alerta_sintetico()   # created_at dentro da validade
        self.assertEqual(
            api.enriquecer_alerta(alerta)["ori"]["total_matches"], 1)
        depois = AGORA_FIXTURE + timedelta(days=2)
        self.assertEqual(api.enriquecer_alerta(
            alerta, agora=depois)["ori"]["total_matches"], 0)

    def test_alerta_invalido_e_atalho_funcional(self):
        with self.assertRaises(ApiError):
            OriApi().enriquecer_alerta(["não", "objeto"])
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "iocs.csv"
            p.write_text(iocs_csv_sinteticos())
            alerta = alerta_sintetico()
            alerta["context"] = {"source.ip": "198.51.100.7"}
            r = enriquecer_fn(alerta, [p], agora=AGORA_FIXTURE)
        self.assertEqual(r["ori"]["total_matches"], 1)


class TestScore(unittest.TestCase):
    """Score de risco: componentes, teto 100, monotonicidade e entradas inválidas."""
    def test_componentes_e_faixa_do_alerta_sintetico(self):
        ori = api_com_fixtures().enriquecer_alerta(
            alerta_sintetico(), agora=AGORA_FIXTURE)["ori"]
        score = ori["score"]
        self.assertEqual(score["componentes"], {
            "severidade_base": 45.0, "ioc": 24.5,
            "corroboracao": 5.0, "contexto": 2.0})
        self.assertEqual((score["score"], score["faixa"]), (76.5, "high"))
        self.assertEqual(score["matches_considerados"], 2)
        self.assertTrue(score["explicacao"])

    def test_sem_ioc_so_severidade_e_contexto(self):
        score = calcular_score(alerta_sem_match_sintetico())
        self.assertEqual((score["score"], score["faixa"]), (10.0, "informational"))
        # aliases PT + contexto (ativo crítico, privilegiado, sucesso)
        score = calcular_score({
            "severidade": "crítica",
            "context": {"asset.criticality": "critical",
                        "user.privileged": True,
                        "event.outcome": "success"}})
        self.assertEqual(score["componentes"]["contexto"], 8.0)  # teto
        self.assertEqual(score["score"], 73.0)

    def test_teto_100_e_monotonico(self):
        matches = [{"type": "ipv4", "effective_confidence": 100,
                    "sources": ["a", "b", "c"]},
                   {"type": "domain", "effective_confidence": 100,
                    "sources": ["d"]}]
        score = calcular_score(
            {"severity": "critical",
             "context": {"asset.criticality": "critical",
                         "user.privileged": True}}, matches)
        self.assertEqual((score["score"], score["faixa"]),
                         (100.0, "critical"))
        um = calcular_score({"severity": "medium"}, matches[:1])
        dois = calcular_score({"severity": "medium"}, matches)
        self.assertGreater(dois["score"], um["score"])

    def test_reaproveita_ori_matches_e_fracao(self):
        enriquecido = api_com_fixtures().enriquecer_alerta(
            alerta_sintetico(), agora=AGORA_FIXTURE)
        self.assertEqual(calcular_score(enriquecido)["score"], 76.5)
        score = calcular_score({"severity": "low"}, [
            {"type": "ipv4", "effective_confidence": 0.8,
             "sources": ["feed-sintetico-a"]}])
        self.assertEqual(score["componentes"]["ioc"], 20.0)

    def test_severidade_desconhecida_e_alerta_invalido(self):
        score = calcular_score({})
        self.assertEqual(score["componentes"]["severidade_base"], 15.0)
        self.assertTrue(any("base neutra" in n
                            for n in score["explicacao"]))
        with self.assertRaises(ApiError):
            calcular_score("não-objeto")


class TestFeeds(unittest.TestCase):
    """Listagem/agregação de feeds e IOCs expirados."""
    def test_agregacao_por_feed(self):
        r = api_com_fixtures().listar_feeds(agora=AGORA_FIXTURE)
        self.assertEqual((r["total_feeds"], r["total_indicadores"],
                          r["indicadores_ativos"]), (2, 6, 6))
        a, b = sorted(r["feeds"], key=lambda f: f["feed"])
        self.assertEqual((a["indicadores"], b["indicadores"]), (3, 4))
        self.assertEqual(a["tipos"], {"domain": 1, "ipv4": 2})
        self.assertEqual(b["confianca_maxima"], 95.0)
        self.assertIn("phishing", b["tags"])
        self.assertTrue(a["proxima_expiracao"])
        # ordenado por nº de indicadores desc
        self.assertEqual(r["feeds"][0]["feed"], "feed-sintetico-b")

    def test_vazio_expirado_e_atalho(self):
        self.assertEqual(OriApi().listar_feeds()["feeds"], [])
        api = OriApi()
        api.importar_texto(json.dumps([
            {"type": "ipv4", "value": "192.0.2.9", "confidence": 90,
             "source": "feed-sintetico-a",
             "valid_until": "2026-12-26T00:00:00Z"}]),
            formato="json", agora=AGORA_FIXTURE)
        depois = AGORA_FIXTURE + timedelta(days=2)
        feed = api.listar_feeds(agora=depois)["feeds"][0]
        self.assertEqual((feed["ativos"], feed["expirados"]), (0, 1))
        self.assertIsNone(feed["proxima_expiracao"])
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "iocs.json"
            p.write_text(json.dumps(iocs_json_sinteticos()))
            r = listar_feeds_fn([p], agora=AGORA_FIXTURE)
        self.assertEqual(r["total_feeds"], 2)


class TestCli(unittest.TestCase):
    """CLI ponta a ponta (arquivos temporários/stdin), códigos de saída e erros."""
    def run_cli(self, argv, stdin_text=""):
        """Roda a CLI em processo; retorna (código, stdout, stderr)."""
        out, err = io.StringIO(), io.StringIO()
        code = main(argv, stdout=out, stderr=err,
                    stdin=io.StringIO(stdin_text))
        return code, out.getvalue(), err.getvalue()

    def arquivos_tmp(self, tmp):
        """Cria arquivos IOC JSON/CSV temporários e retorna seus caminhos."""
        pj, pc, pa = (Path(tmp) / n for n in
                      ("iocs.json", "iocs.csv", "alerta.json"))
        pj.write_text(json.dumps(iocs_json_sinteticos()))
        pc.write_text(iocs_csv_sinteticos())
        pa.write_text(json.dumps(alerta_sintetico()))
        return pj, pc, pa

    def test_importar_json_csv_e_detalhar(self):
        with tempfile.TemporaryDirectory() as tmp:
            pj, pc, _ = self.arquivos_tmp(tmp)
            code, out, _ = self.run_cli(
                ["importar-ioc", str(pj), str(pc), "--agora", AGORA_ISO])
            self.assertEqual(code, 0)
            r = json.loads(out)
            self.assertEqual((r["total_indicadores"], r["rejeitados"]),
                             (6, 0))
            self.assertNotIn("indicadores", r)
            code, out, _ = self.run_cli(
                ["importar-ioc", str(pj), "--detalhar",
                 "--agora", AGORA_ISO, "--formato", "texto"])
            self.assertEqual(code, 0)
            self.assertIn("3 indicador(es) distinto(s)", out)

    def test_importar_stdin_estrito_e_erros(self):
        code, out, _ = self.run_cli(
            ["importar-ioc", "-", "--formato-entrada", "csv",
             "--agora", AGORA_ISO], stdin_text=iocs_csv_sinteticos())
        self.assertEqual((code, json.loads(out)["aceitos"]), (0, 3))
        ruim = json.dumps([{"type": "ipv4", "value": "999.1.1.1"}])
        code, out, _ = self.run_cli(["importar-ioc", "-", "--estrito"],
                                    stdin_text=ruim)
        self.assertEqual(code, 3)
        self.assertEqual(json.loads(out)["rejeitados"], 1)
        code, _, err = self.run_cli(
            ["importar-ioc", "https://feed.example.invalid/x.json"])
        self.assertEqual(code, 2)
        self.assertIn("erro:", err)

    def test_enriquecer_e_score(self):
        with tempfile.TemporaryDirectory() as tmp:
            pj, pc, pa = self.arquivos_tmp(tmp)
            code, out, _ = self.run_cli(
                ["enriquecer-alerta", str(pa), "--ioc", str(pj),
                 "--ioc", str(pc), "--agora", AGORA_ISO])
            self.assertEqual(code, 0)
            r = json.loads(out)
            self.assertEqual(r["ori"]["total_matches"], 2)
            self.assertEqual(r["ori"]["score"]["score"], 76.5)
            # score a partir do alerta já enriquecido, sem --ioc
            code, out, _ = self.run_cli(
                ["calcular-score", "-", "--formato", "texto"],
                stdin_text=json.dumps(r))
            self.assertEqual(code, 0)
            self.assertIn("score 76.5/100 (high)", out)

    def test_listar_feeds_texto_e_sem_ioc(self):
        with tempfile.TemporaryDirectory() as tmp:
            pj, pc, _ = self.arquivos_tmp(tmp)
            code, out, _ = self.run_cli(
                ["listar-feeds", "--ioc", str(pj), "--ioc", str(pc),
                 "--agora", AGORA_ISO, "--formato", "texto"])
            self.assertEqual(code, 0)
            self.assertIn("feed-sintetico-a", out)
            self.assertIn("2 feed(s)", out)
        code, _, err = self.run_cli(["listar-feeds"])
        self.assertEqual(code, 2)
        self.assertIn("--ioc", err)

    def test_saida_em_arquivo_e_alerta_invalido(self):
        with tempfile.TemporaryDirectory() as tmp:
            pj, _, pa = self.arquivos_tmp(tmp)
            destino = Path(tmp) / "sub" / "saida.json"
            code, out, _ = self.run_cli(
                ["enriquecer-alerta", str(pa), "--ioc", str(pj),
                 "--agora", AGORA_ISO, "--saida", str(destino)])
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out)["saida"], str(destino))
            gravado = json.loads(destino.read_text())
            self.assertEqual(gravado["ori"]["total_matches"], 2)
        code, _, err = self.run_cli(["calcular-score", "-"],
                                    stdin_text="{quebrado")
        self.assertEqual(code, 2)
        self.assertIn("JSON válido", err)
        code, _, _ = self.run_cli(["calcular-score", "-"],
                                  stdin_text="[1, 2]")
        self.assertEqual(code, 2)

    def test_modulo_executavel(self):
        with tempfile.TemporaryDirectory() as tmp:
            pj, _, _ = self.arquivos_tmp(tmp)
            env = {**os.environ, "PYTHONPATH": str(ROOT / "src")}
            proc = subprocess.run(
                [sys.executable, "-m", "ori_api_cli", "listar-feeds",
                 "--ioc", str(pj), "--agora", AGORA_ISO],
                capture_output=True, text=True, env=env, cwd=ROOT,
                timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(json.loads(proc.stdout)["total_feeds"], 2)


if __name__ == "__main__":
    unittest.main()
