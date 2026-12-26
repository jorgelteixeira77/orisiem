"""Valida workflows n8n: JSON, conexões, sem segredos, aprovação SOAR."""
import json, re, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WF = ROOT / "automations" / "n8n" / "workflows"
SECRET = re.compile(r"(sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16}|"
                    r"-----BEGIN|password\s*[:=]\s*['\"][^'\"]+)", re.I)

class TestN8nWorkflows(unittest.TestCase):
    def files(self):
        return sorted(WF.glob("*.json"))

    def test_catalogo_amplo(self):
        self.assertGreaterEqual(len(self.files()), 24)

    def test_json_e_conexoes_validas(self):
        for f in self.files():
            data = json.loads(f.read_text())
            names = {n["name"] for n in data["nodes"]}
            self.assertTrue(data["name"].startswith("ORI"), f.name)
            self.assertFalse(data["active"], f.name)
            for src, conns in data["connections"].items():
                self.assertIn(src, names, f.name)
                for outs in conns["main"]:
                    for edge in outs:
                        self.assertIn(edge["node"], names, f.name)

    def test_sem_credenciais_embutidas(self):
        for f in self.files():
            text = f.read_text()
            self.assertIsNone(SECRET.search(text), f.name)
            self.assertNotIn('"credentials"', text, f.name)

    def test_soar_exige_aprovacao_humana(self):
        data = json.loads((WF / "05-soar-aprovacao-humana.json").read_text())
        types = [n["type"] for n in data["nodes"]]
        self.assertIn("n8n-nodes-base.wait", types)
        text = json.dumps(data)
        self.assertIn("dry_run", text)
        self.assertIn("Aprovado?", text)

    def test_webhooks_exigem_tenant(self):
        for f in self.files():
            data = json.loads(f.read_text())
            if any(n["type"].endswith(".webhook") for n in data["nodes"]):
                self.assertIn("tenant_id", f.read_text(), f.name)

if __name__ == "__main__":
    unittest.main()
