#!/usr/bin/env bash
# Smoke test pós-deploy do lab ORI SIEM (somente leitura).
# Uso: ./smoke-test.sh <host-ssh> [usuario]
set -euo pipefail
HOST="${1:?uso: smoke-test.sh <host> [usuario]}"
USER_SSH="${2:-oriops}"
ssh -o BatchMode=yes -o ConnectTimeout=10 "${USER_SSH}@${HOST}" bash -s <<'EOS'
set -euo pipefail
echo "== sistema =="; uname -a; lsb_release -ds 2>/dev/null || true
echo "== servico =="; systemctl is-active ori-siem.service
echo "== dashboard local (privado) =="
curl -fsS -o /dev/null -w "HTTP %{http_code}\n" http://127.0.0.1:8080/
echo "== portas escutando (nao deve haver 8080 publico) =="
ss -tlnp 2>/dev/null | grep -E ':(22|8080)\b' || ss -tln | grep -E ':(22|8080)\b'
echo "== firewall =="; sudo ufw status verbose | head -20
echo "== disco/memoria =="; df -h / | tail -1; free -h | head -2
echo "SMOKE OK"
EOS
