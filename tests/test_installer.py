"""Testes seguros do instalador Ubuntu Server: sintaxe e dry-run, sem instalar."""

from __future__ import annotations

import subprocess
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
INSTALLER = ROOT / "install.sh"


def run_installer(*args: str) -> subprocess.CompletedProcess[str]:
    """Executa o instalador capturando saída; os testes usam apenas dry-run/help."""
    return subprocess.run(
        [str(INSTALLER), *args],
        cwd=ROOT,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=20,
        check=False,
    )


class InstallerTest(unittest.TestCase):
    """Valida o contrato operacional sem tocar em systemd, APT ou diretórios do host."""

    def test_bash_syntax_and_executable(self) -> None:
        """O script deve ser executável e passar em `bash -n`."""
        self.assertTrue(INSTALLER.stat().st_mode & 0o111)
        result = subprocess.run(
            ["bash", "-n", str(INSTALLER)],
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=20,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_help_documents_all_operations(self) -> None:
        """A ajuda deve expor instalação, backup, upgrade, uninstall e healthcheck."""
        result = run_installer("--help")
        self.assertEqual(result.returncode, 0, result.stderr)
        for term in ("install", "upgrade", "backup", "uninstall", "healthcheck", "--dry-run"):
            self.assertIn(term, result.stdout)

    def test_native_lab_dry_run_is_local_and_idempotent_plan(self) -> None:
        """Lab nativo deve planejar usuário, systemd, venv e bind local."""
        result = run_installer("install", "--dry-run", "--mode", "lab", "--yes")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("usuário de sistema ori-siem/ori-siem", result.stdout)
        self.assertIn("python3 -m venv --system-site-packages /opt/ori-siem/venv", result.stdout)
        self.assertIn("python3-yaml", result.stdout)
        self.assertIn("/etc/systemd/system/ori-siem.service", result.stdout)
        self.assertIn("ori-siem-healthcheck.timer", result.stdout)
        self.assertIn("nenhum arquivo/serviço foi alterado", result.stdout)

    def test_docker_production_dry_run_with_restricted_ufw(self) -> None:
        """Docker/UFW devem aparecer no plano sem abrir a porta para qualquer origem."""
        result = run_installer(
            "install", "--dry-run", "--mode", "production", "--runtime", "docker",
            "--enable-ufw", "--ufw-source", "192.168.1.0/24", "--yes",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("docker.io docker-compose-v2", result.stdout)
        self.assertIn("/opt/ori-siem/compose.yml", result.stdout)
        self.assertIn("ufw allow from 192.168.1.0/24", result.stdout)
        self.assertNotIn("ufw allow 8080", result.stdout)

    def test_podman_dry_run(self) -> None:
        """Podman deve instalar runtime e Compose compatível no plano."""
        result = run_installer(
            "install", "--dry-run", "--mode", "production", "--runtime", "podman", "--yes"
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("podman podman-compose", result.stdout)

    def test_backup_uninstall_healthcheck_dry_runs(self) -> None:
        """Operações de manutenção devem ser simuláveis sem root nem efeitos."""
        backup = run_installer("backup", "--dry-run", "--yes")
        self.assertEqual(backup.returncode, 0, backup.stderr)
        self.assertIn("criar backup /var/backups/ori-siem/", backup.stdout)

        uninstall = run_installer("uninstall", "--dry-run", "--purge", "--yes")
        self.assertEqual(uninstall.returncode, 0, uninstall.stderr)
        self.assertIn("systemctl disable --now", uninstall.stdout)
        self.assertIn("remover usuário/grupo", uninstall.stdout)

        health = run_installer("healthcheck", "--dry-run")
        self.assertEqual(health.returncode, 0, health.stderr)
        self.assertIn("verificar systemd", health.stdout)

    def test_production_public_bind_requires_tls_acknowledgement(self) -> None:
        """Produção fora de localhost sem proxy/TLS deve falhar fechado."""
        result = run_installer(
            "install", "--dry-run", "--mode", "production", "--bind", "0.0.0.0", "--yes"
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("proxy HTTPS", result.stderr)

    def test_ufw_requires_source_cidr(self) -> None:
        """UFW sem origem restrita deve ser recusado."""
        result = run_installer("install", "--dry-run", "--enable-ufw", "--yes")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("exige --ufw-source", result.stderr)


if __name__ == "__main__":
    unittest.main()
