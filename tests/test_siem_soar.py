#!/usr/bin/env python3
"""Testes do MVP — somente unittest (stdlib). Rode: python3 -m unittest discover -s tests -v"""
import json
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import siem_soar_mvp as s  # noqa: E402

BASE = datetime(2026, 12, 25, 21, 0, 0, tzinfo=timezone.utc)


def auth(offset_s, outcome="login_failed", ip="203.0.113.10", user="admin"):
    """Linha JSON de autenticação sintética em BASE + offset_s."""
    return json.dumps({"timestamp": s.iso(BASE + timedelta(seconds=offset_s)),
                       "action": outcome, "src_ip": ip, "user": user, "dataset": "auth"})


def deny(offset_s, port, ip="198.51.100.7"):
    """Linha key=value de deny de firewall sintética em BASE + offset_s."""
    return (f"timestamp={s.iso(BASE + timedelta(seconds=offset_s))} action=deny "
            f"src={ip} dst=10.0.0.5 dport={port}")


class TestNormalizacao(unittest.TestCase):
    """parse_line: aliases ECS, syslog sshd, KV e quarentena de malformado."""
    def test_json_aliases_ecs(self):
        e = s.parse_line(auth(0), 1)
        self.assertEqual(e["event"]["category"], ["authentication"])
        self.assertEqual(e["event"]["outcome"], "failure")
        self.assertEqual(e["source"]["ip"], "203.0.113.10")
        self.assertEqual(e["user"]["name"], "admin")

    def test_syslog_sshd(self):
        e = s.parse_line("Dec 25 21:10:00 srv-01 sshd[9]: Failed password for invalid user "
                         "root from 192.0.2.55 port 51000 ssh2", 1, year=2026)
        self.assertEqual((e["user"]["name"], e["source"]["ip"], e["host"]["name"]),
                         ("root", "192.0.2.55", "srv-01"))
        self.assertEqual(e["@timestamp"], "2026-12-25T21:10:00Z")

    def test_kv_firewall_e_ip_invalido(self):
        e = s.parse_line(deny(0, 22), 1)
        self.assertEqual(e["event"]["action"], "connection_denied")
        self.assertEqual(e["destination"]["port"], 22)
        bad = s.parse_line('{"action":"login_failed","src_ip":"999.1.1.1"}', 2)
        self.assertIsNone(bad["source"]["ip"])  # inválido vira None, não quebra

    def test_malformado_quarentena_sem_crash(self):
        p = s.Pipeline()
        p.process_line("{quebrado")
        p.process_line("")
        p.process_line(auth(0))
        self.assertEqual(p.stats["quarantined"], 1)
        self.assertEqual(p.stats["parsed"], 1)


class TestCorrelacao(unittest.TestCase):
    """Regras de correlação: brute force, janela, sucesso após falhas, port scan."""
    def test_brute_force_limiar_e_dedup(self):
        p = s.Pipeline()
        for i in range(4):
            self.assertEqual(p.process_line(auth(i * 10)), [])
        alerts = p.process_line(auth(40))          # 5ª falha dispara
        self.assertEqual([a["rule"]["id"] for a in alerts], ["SIEM-001"])
        self.assertEqual(p.process_line(auth(50)), [])  # cooldown: sem duplicar
        self.assertEqual(len(p.alerts), 1)
        self.assertEqual(p.alerts[0]["count"], 5)
        self.assertEqual(len(p.alerts[0]["evidence_event_ids"]), 5)

    def test_fora_da_janela_nao_dispara(self):
        p = s.Pipeline()
        for i in range(5):
            p.process_line(auth(i * 200))  # espaçadas > janela de 300s no total
        self.assertEqual(p.alerts, [])

    def test_sucesso_apos_falhas_critico(self):
        p = s.Pipeline()
        for i in range(3):
            p.process_line(auth(i * 10))
        alerts = p.process_line(auth(40, outcome="login_success"))
        self.assertEqual(alerts[0]["rule"]["id"], "SIEM-002")
        self.assertEqual(alerts[0]["severity"], "critical")

    def test_sucesso_sem_falhas_nao_alerta(self):
        p = s.Pipeline()
        self.assertEqual(p.process_line(auth(0, outcome="login_success")), [])

    def test_port_scan_portas_distintas(self):
        p = s.Pipeline()
        for i in range(9):
            p.process_line(deny(i, 1000 + i))
        p.process_line(deny(9, 1000))  # porta repetida não conta de novo
        self.assertEqual(p.alerts, [])
        alerts = p.process_line(deny(10, 2000))  # 10ª porta distinta
        self.assertEqual(alerts[0]["rule"]["id"], "SIEM-003")

    def test_entidades_diferentes_nao_misturam(self):
        p = s.Pipeline()
        for i in range(4):
            p.process_line(auth(i * 10, ip="203.0.113.1"))
            p.process_line(auth(i * 10, ip="203.0.113.2"))
        self.assertEqual(p.alerts, [])


class TestPlaybook(unittest.TestCase):
    """Playbook: dry-run padrão, aprovação obrigatória e idempotência."""
    def _alert(self, p):
        """Alerta sintético p/ testes de playbook."""
        for i in range(5):
            p.process_line(auth(i * 10))
        return p.alerts[0]

    def test_dry_run_padrao_nada_executa(self):
        p = s.Pipeline()
        self._alert(p)
        self.assertTrue(p.actions)
        self.assertTrue(all(a["status"] == "dry_run" for a in p.actions))

    def test_aprovacao_obrigatoria_para_bloqueio(self):
        p = s.Pipeline(execute_playbooks=True)  # sem aprovar block_ip
        self._alert(p)
        by_action = {a["action"]: a["status"] for a in p.actions}
        self.assertEqual(by_action["block_ip"], "pending_approval")
        self.assertEqual(by_action["notify_soc"], "executed_simulated")

    def test_com_aprovacao_e_idempotencia(self):
        p = s.Pipeline(execute_playbooks=True, approved=("block_ip",))
        alert = self._alert(p)
        self.assertEqual({a["action"]: a["status"] for a in p.actions}["block_ip"],
                         "executed_simulated")
        again = p.runner.run(alert, execute=True, approved=("block_ip",))
        self.assertTrue(all(a["status"] == "skipped_duplicate" for a in again
                            if a["action"] in {"collect_evidence", "notify_soc",
                                               "block_ip", "create_ticket"}))


class TestPontaAPonta(unittest.TestCase):
    """Demo das três regras e persistência SQLite."""
    def test_demo_tres_regras(self):
        p = s.Pipeline()
        for line in s.demo_lines():
            p.process_line(line)
        self.assertEqual({a["rule"]["id"] for a in p.alerts},
                         {"SIEM-001", "SIEM-002", "SIEM-003"})
        self.assertEqual(len(p.alerts), 3)  # dedup: 1 alerta por regra/entidade
        self.assertEqual(p.stats["quarantined"], 1)

    def test_sqlite_persiste(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "siem.db")
            p = s.Pipeline(store=s.Store(db))
            for i in range(5):
                p.process_line(auth(i * 10))
            import sqlite3
            con = sqlite3.connect(db)
            self.assertEqual(con.execute("SELECT COUNT(*) FROM events").fetchone()[0], 5)
            self.assertEqual(con.execute("SELECT COUNT(*) FROM alerts").fetchone()[0], 1)
            self.assertGreater(con.execute("SELECT COUNT(*) FROM actions").fetchone()[0], 0)


if __name__ == "__main__":
    unittest.main()
