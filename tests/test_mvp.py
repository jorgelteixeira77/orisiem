"""Smoke tests do backend MVP (normalize + correlação/playbook simulado)."""
import sys, unittest
sys.path.insert(0,"backend")
from mvp import normalize, Correlator
class T(unittest.TestCase):
 """Normalização de login falho e alerta/playbook após 3 falhas do mesmo usuário/IP."""
 def test_normalize(self):
  e=normalize({"message":"login failed user=bob","src_ip":"10.0.0.1"}); self.assertEqual(e["activity"],"auth_failure")
 def test_correlation_alert_playbook(self):
  c=Correlator(3); r=None
  for _ in range(3): r=c.ingest({"message":"failed","user":"alice","src_ip":"1.2.3.4"})
  self.assertEqual(r["alert"]["severity"],"high"); self.assertEqual(r["playbook"]["status"],"simulated")
if __name__=="__main__": unittest.main()
