"""Testes multi-tenant/IAM: isolamento, RBAC+ABAC, sessões, chaves, auditoria."""
import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from siem_soar import (AuthorizationError, Engine, Event, OidcClaimsAdapter,
                       RoleAssignment, SamlClaimsAdapter, Tenant,
                       TenantEnvironment, TenantStore, TenantUser,
                       TenancyError)
from siem_soar.rules import Rule

NOW = datetime(2026, 12, 25, 22, 30, tzinfo=timezone.utc)
A = TenantEnvironment("cliente-a", "prod")
B = TenantEnvironment("cliente-b", "prod")


def make_store():
    """Loja sintética: 2 clientes, especialistas centrais e papéis por escopo."""
    store = TenantStore(master_key=b"k" * 32)
    store.create_tenant(Tenant("cliente-a", "Cliente A", ("prod", "ot")))
    store.create_tenant(Tenant("cliente-b", "Cliente B", ("prod",)))
    for uid, name in [("admin", "Admin Plataforma"), ("n2", "Analista N2"),
                      ("n1", "Analista N1"), ("aud", "Auditora"),
                      ("cli", "Cliente Leitura"), ("cti", "Analista CTI")]:
        store.add_user(TenantUser(uid, name, mfa_enrolled=True))
    store.assign(RoleAssignment("admin", "platform_admin"))
    store.assign(RoleAssignment("n2", "analyst_n2", "cliente-a"))
    store.assign(RoleAssignment("n1", "analyst_n1", "cliente-a"))
    store.assign(RoleAssignment("aud", "auditor", "cliente-a"))
    store.assign(RoleAssignment("cli", "client_readonly", "cliente-b"))
    store.assign(RoleAssignment("cti", "cti_analyst", "cliente-a",
                                environments=("prod",)))
    return store


class IsolationTest(unittest.TestCase):
    """Dados de um cliente nunca aparecem para outro."""

    def setUp(self):
        self.store = make_store()
        self.n2 = self.store.principal("n2", mfa_verified=True)
        self.cli = self.store.principal("cli", mfa_verified=True)
        self.admin = self.store.principal("admin", mfa_verified=True)

    def test_same_id_different_tenants_do_not_collide(self):
        self.store.put(self.n2, A, "alerts", {"id": "1", "title": "A"})
        # cliente-b grava via papel de escrita? client_readonly não grava:
        with self.assertRaises(AuthorizationError):
            self.store.put(self.cli, B, "alerts", {"id": "1", "title": "B"})
        self.assertEqual(self.store.get(self.n2, A, "alerts", "1")["title"], "A")
        self.assertIsNone(self.store.get(self.cli, B, "alerts", "1"))

    def test_cross_tenant_read_denied_and_audited(self):
        self.store.put(self.n2, A, "cases", {"id": "c1", "secret": "a"})
        with self.assertRaises(AuthorizationError):
            self.store.list(self.cli, A, "cases")
        with self.assertRaises(AuthorizationError):
            self.store.get(self.n2, B, "cases", "c1")
        denies = [e for e in self.store.audit.entries
                  if e["decision"] == "deny"]
        self.assertGreaterEqual(len(denies), 2)
        self.assertTrue(self.store.audit.verify_chain())

    def test_record_marked_other_tenant_refused(self):
        with self.assertRaises(AuthorizationError):
            self.store.put(self.n2, A, "events",
                           {"id": "e1", "tenant_id": "cliente-b"})

    def test_platform_admin_cannot_read_client_data(self):
        self.store.put(self.n2, A, "alerts", {"id": "1"})
        with self.assertRaises(AuthorizationError):
            self.store.list(self.admin, A, "alerts")
        self.assertEqual(self.store.tenants_visible_to(self.admin),
                         ["cliente-a", "cliente-b"])
        self.assertEqual(self.store.tenants_visible_to(self.n2), ["cliente-a"])

    def test_environment_scope(self):
        ot = TenantEnvironment("cliente-a", "ot")
        cti = self.store.principal("cti", mfa_verified=True)
        self.assertEqual(self.store.list(cti, A, "cti"), [])
        with self.assertRaises(AuthorizationError):
            self.store.list(cti, ot, "cti")

    def test_dashboard_summary_only_own_tenant(self):
        self.store.put(self.n2, A, "alerts", {"id": "1"})
        summary = self.store.dashboard_summary(self.n2, A)
        self.assertEqual(summary["counts"]["alerts"], 1)
        with self.assertRaises(AuthorizationError):
            self.store.dashboard_summary(self.n2, B)

    def test_returned_records_are_copies(self):
        self.store.put(self.n2, A, "alerts", {"id": "1", "title": "x"})
        got = self.store.get(self.n2, A, "alerts", "1")
        got["title"] = "adulterado"
        self.assertEqual(self.store.get(self.n2, A, "alerts", "1")["title"], "x")


class AuthorizationTest(unittest.TestCase):
    """RBAC, ABAC, MFA, expiração, break-glass e papéis."""

    def setUp(self):
        self.store = make_store()

    def test_mfa_required_by_tenant(self):
        n2_no_mfa = self.store.principal("n2", mfa_verified=False)
        with self.assertRaises(AuthorizationError):
            self.store.list(n2_no_mfa, A, "alerts")

    def test_n1_cannot_write_or_approve(self):
        n1 = self.store.principal("n1", mfa_verified=True)
        self.assertEqual(self.store.list(n1, A, "alerts"), [])
        with self.assertRaises(AuthorizationError):
            self.store.put(n1, A, "alerts", {"id": "1"})
        decision = self.store.policy.authorize(n1, "soar:approve", A)
        self.assertFalse(decision.allowed)

    def test_auditor_readonly_and_audit_scoped(self):
        aud = self.store.principal("aud", mfa_verified=True)
        self.assertEqual(self.store.list(aud, A, "cases"), [])
        with self.assertRaises(AuthorizationError):
            self.store.put(aud, A, "cases", {"id": "1"})
        entries = self.store.audit.for_tenant("cliente-a")
        self.assertTrue(all(e["tenant_id"] == "cliente-a" for e in entries))

    def test_expired_assignment_denied(self):
        self.store.assign(RoleAssignment(
            "n1", "analyst_n3", "cliente-b",
            expires_at=NOW - timedelta(minutes=1)))
        n1 = self.store.principal("n1", mfa_verified=True)
        decision = self.store.policy.authorize(n1, "alerts:read", B, now=NOW)
        self.assertFalse(decision.allowed)

    def test_data_permission_without_scope_denied(self):
        n2 = self.store.principal("n2", mfa_verified=True)
        self.assertFalse(
            self.store.policy.authorize(n2, "alerts:read", None).allowed)

    def test_break_glass_temporary_justified_approved(self):
        admin = self.store.principal("admin", mfa_verified=True)
        with self.assertRaises(TenancyError):  # autoaprovação
            self.store.policy.create_break_glass(
                user_id="admin", tenant_id="cliente-a",
                permissions=["alerts:read"], reason="incidente grave cliente",
                approved_by="admin", now=NOW)
        grant = self.store.policy.create_break_glass(
            user_id="admin", tenant_id="cliente-a",
            permissions=["alerts:read"], reason="incidente grave cliente A",
            approved_by="n2", minutes=30, now=NOW)
        self.assertTrue(self.store.policy.authorize(
            admin, "alerts:read", A, purpose="incidente", now=NOW).allowed)
        self.assertFalse(self.store.policy.authorize(
            admin, "cases:read", A, purpose="incidente", now=NOW).allowed)
        self.assertFalse(self.store.policy.authorize(
            admin, "alerts:read", A, purpose="incidente",
            now=NOW + timedelta(minutes=31)).allowed)
        self.assertTrue(grant.grant_id.startswith("bg-"))

    def test_role_assignment_requires_tenant(self):
        with self.assertRaises(TenancyError):
            RoleAssignment("n2", "analyst_n2")
        with self.assertRaises(TenancyError):
            RoleAssignment("admin", "platform_admin", "cliente-a")

    def test_suspended_tenant_blocks_data(self):
        self.store.tenants["cliente-a"] = Tenant(
            "cliente-a", "Cliente A", ("prod", "ot"), status="suspended")
        self.store.policy.register_tenant(self.store.tenants["cliente-a"])
        n2 = self.store.principal("n2", mfa_verified=True)
        with self.assertRaises(AuthorizationError):
            self.store.list(n2, A, "alerts")


class IdentitySessionKeyTest(unittest.TestCase):
    """OIDC/SAML claims, sessões revogáveis e chaves por tenant."""

    def test_oidc_claims_mfa_and_audience(self):
        adapter = OidcClaimsAdapter(issuer="https://idp.example.invalid",
                                    audience="ori-siem")
        claims = adapter.to_claims({
            "iss": "https://idp.example.invalid", "aud": "ori-siem",
            "sub": "n2", "email": "n2@example.invalid", "amr": ["pwd", "mfa"],
            "exp": (NOW + timedelta(hours=1)).timestamp()}, now=NOW)
        self.assertTrue(claims.mfa_verified)
        with self.assertRaises(AuthorizationError):
            adapter.to_claims({"iss": "x", "aud": "ori-siem", "sub": "n2",
                               "exp": (NOW + timedelta(hours=1)).timestamp()},
                              now=NOW)

    def test_saml_claims(self):
        adapter = SamlClaimsAdapter(issuer="idp", audience="ori-siem-sp")
        claims = adapter.to_claims({
            "issuer": "idp", "audience": "ori-siem-sp", "name_id": "n2",
            "not_on_or_after": NOW + timedelta(minutes=5),
            "authn_context": "urn:mfa:totp", "groups": ["soc-n2"]}, now=NOW)
        self.assertTrue(claims.mfa_verified)
        self.assertEqual(claims.groups, ("soc-n2",))

    def test_session_issue_validate_revoke(self):
        store = make_store()
        token, session = store.sessions.issue("n2", mfa_verified=True, now=NOW)
        self.assertEqual(store.sessions.validate(token, now=NOW).user_id, "n2")
        self.assertTrue(store.sessions.revoke(token, now=NOW))
        with self.assertRaises(AuthorizationError):
            store.sessions.validate(token, now=NOW)
        self.assertTrue(session.session_id.startswith("ses-"))

    def test_disable_user_revokes_sessions(self):
        store = make_store()
        token, _ = store.sessions.issue("n2", now=NOW)
        self.assertEqual(store.disable_user("n2", now=NOW), 1)
        with self.assertRaises(AuthorizationError):
            store.sessions.validate(token, now=NOW)
        n2 = store.principal("n2", mfa_verified=True)
        self.assertFalse(store.policy.authorize(n2, "alerts:read", A).allowed)

    def test_tenant_keys_isolate_seal_and_signature(self):
        store = make_store()
        sealed = store.keyring.seal("cliente-a", b"segredo-sintetico")
        self.assertEqual(store.keyring.unseal("cliente-a", sealed),
                         b"segredo-sintetico")
        with self.assertRaises(AuthorizationError):
            store.keyring.unseal("cliente-b", sealed)
        sig = store.keyring.sign("cliente-a", b"registro")
        self.assertTrue(store.keyring.verify("cliente-a", b"registro", sig))
        self.assertFalse(store.keyring.verify("cliente-b", b"registro", sig))

    def test_audit_chain_detects_tampering(self):
        store = make_store()
        n2 = store.principal("n2", mfa_verified=True)
        store.put(n2, A, "alerts", {"id": "1"})
        self.assertTrue(store.audit.verify_chain())
        store.audit.entries[0]["detail"] = "adulterado"
        self.assertFalse(store.audit.verify_chain())


class EngineTenantTest(unittest.TestCase):
    """Engine por tenant carimba e recusa evento de outro cliente."""

    def _engine(self):
        rule = Rule.from_dict({
            "id": "T-1", "title": "Falha", "level": "high", "alert": True,
            "detection": {"selection": {"event.action": "login_failed"},
                          "condition": "selection"}})
        return Engine([rule], tenant_id="cliente-a", environment="prod")

    def test_event_and_alert_stamped(self):
        result = self._engine().process(
            Event.from_dict({"event.action": "login_failed"}))
        self.assertEqual(result["event"]["tenant_id"], "cliente-a")
        self.assertEqual(result["alerts"][0]["tenant_id"], "cliente-a")
        self.assertEqual(result["alerts"][0]["environment"], "prod")

    def test_foreign_event_refused(self):
        event = Event.from_dict({"event.action": "login_failed",
                                 "ori.tenant_id": "cliente-b"})
        with self.assertRaises(ValueError):
            self._engine().process(event)


if __name__ == "__main__":
    unittest.main()
