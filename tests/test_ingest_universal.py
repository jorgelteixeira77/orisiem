#!/usr/bin/env python3
"""Ingestão universal/normalização automática — fixtures sintéticas."""
import sys
import unittest
from datetime import timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from siem_soar.ingest import (  # noqa: E402
    SchemaRegistry, UniversalConnector, detect_format, parse_any,
    parse_many, parse_timestamp_any)

FIX = ROOT / "exemplos" / "formatos"


class TestFormatos(unittest.TestCase):
    """parse_any por formato (JSON, syslog, CEF/LEEF, KV, XML, cloud, domínios)."""
    def assertEvent(self, raw, fmt=None, **fields):
        """Parseia `raw`, exige ok/formato/campos e presença de OCSF + qualidade."""
        r = parse_any(raw)
        self.assertTrue(r.ok, r.quarantine)
        if fmt:
            self.assertEqual(r.format, fmt)
        for key, value in fields.items():
            self.assertEqual(r.event.fields.get(key), value, key)
        self.assertIn("ocsf.class_uid", r.event.fields)
        self.assertGreater(r.event.fields["ori.quality"], 0)
        return r.event

    def test_json_aliases_e_timezone(self):
        e = self.assertEvent(
            '{"src_ip":"203.0.113.10","user":"DOMINIO\\\\alice",'
            '"action":"login_failed","timestamp":"2026-12-25T21:00:00-03:00"}',
            "json", **{"source.ip": "203.0.113.10", "user.name": "alice",
                       "user.domain": "DOMINIO", "event.outcome": "failure"})
        self.assertEqual(e.timestamp.hour, 0)  # -03:00 -> UTC dia seguinte
        self.assertEqual(e.timestamp.tzinfo, timezone.utc)

    def test_syslog_3164_e_5424(self):
        self.assertEvent(
            "Dec 25 21:00:01 srv-01 sshd[9]: Failed password for root "
            "from 192.0.2.55 port 51000 ssh2", "syslog_rfc3164",
            **{"user.name": "root", "source.ip": "192.0.2.55",
               "event.outcome": "failure"})
        e = self.assertEvent(
            '<134>1 2026-12-25T21:00:00Z srv-01 sshd 9 ID47 '
            '[exampleSDID@32473 iut="3"] Accepted password for alice '
            'from 192.168.1.50', "syslog_rfc5424",
            **{"event.outcome": "success", "host.name": "srv-01"})
        self.assertEqual(
            e.fields["syslog.structured_data.exampleSDID@32473.iut"], "3")

    def test_cef_e_leef(self):
        self.assertEvent(
            "CEF:0|Ex|FW|1.0|100|Malware detected|8|src=203.0.113.10 "
            "dst=10.0.0.5 dpt=443 suser=alice msg=coisa ruim",
            "cef", **{"source.ip": "203.0.113.10",
                      "destination.port": 443, "event.severity": "high",
                      "rule.name": "Malware detected"})
        self.assertEvent(
            "LEEF:2.0|Ex|Proxy|1.0|42|\tsrc=203.0.113.10\tusrName=bob",
            "leef", **{"source.ip": "203.0.113.10", "user.name": "bob"})

    def test_kv_apache_texto(self):
        self.assertEvent(
            "timestamp=2026-12-25T21:00:00Z action=deny src=203.0.113.10 "
            "dst=10.0.0.5 dport=22", "key_value",
            **{"event.outcome": "failure", "destination.port": 22})
        self.assertEvent(
            '203.0.113.10 - alice [25/Dec/2026:21:00:00 -0300] '
            '"GET /admin HTTP/1.1" 403 512 "-" "Mozilla/5.0"', "apache",
            **{"http.response.status_code": 403, "user.name": "alice"})
        e = self.assertEvent(
            "falha vinda de 198.51.100.7 para https://evil.invalid/x "
            "hash " + "a" * 64, "text",
            **{"source.ip": "198.51.100.7", "url.domain": "evil.invalid",
               "file.hash.sha256": "a" * 64})
        self.assertLess(e.fields["ori.quality"], 0.8)

    def test_windows_xml_e_json(self):
        self.assertEvent(
            "<Event><System><EventID>4625</EventID><Channel>Security"
            "</Channel><Computer>WS-01</Computer>"
            '<TimeCreated SystemTime="2026-12-25T21:00:00Z"/></System>'
            '<EventData><Data Name="TargetUserName">alice</Data>'
            '<Data Name="IpAddress">203.0.113.10</Data></EventData></Event>',
            "windows_event_xml",
            **{"user.name": "alice", "event.action": "logon",
               "event.outcome": "failure", "event.code": "4625"})
        self.assertEvent(
            '{"EventID":4624,"Channel":"Security","Computer":"WS-02",'
            '"TimeCreated":"2026-12-25T21:00:00Z","EventData":'
            '{"TargetUserName":"bob","IpAddress":"192.168.1.60"}}',
            "windows_event_json", **{"event.outcome": "success"})

    def test_cloud_aws_azure_gcp(self):
        self.assertEvent(
            '{"eventSource":"iam.amazonaws.com","eventName":"CreateUser",'
            '"awsRegion":"sa-east-1","eventTime":"2026-12-25T21:00:00Z",'
            '"sourceIPAddress":"203.0.113.10","userIdentity":'
            '{"userName":"alice"}}', "aws_cloudtrail",
            **{"cloud.provider": "aws", "user.name": "alice"})
        self.assertEvent(
            '{"timeGenerated":"2026-12-25T21:00:00Z","operationName":'
            '"Microsoft.Compute/virtualMachines/write","resourceId":"/x",'
            '"callerIpAddress":"203.0.113.10","resultType":"Failure"}',
            "azure", **{"cloud.provider": "azure",
                        "event.outcome": "failure"})
        self.assertEvent(
            '{"insertId":"a","logName":"projects/d/logs/audit",'
            '"timestamp":"2026-12-25T21:00:00Z","severity":"ERROR",'
            '"resource":{"type":"gce_instance","labels":'
            '{"project_id":"demo"}},"protoPayload":{"methodName":"insert",'
            '"authenticationInfo":{"principalEmail":"a@exemplo.invalid"},'
            '"requestMetadata":{"callerIp":"203.0.113.10"}}}', "gcp",
            **{"cloud.provider": "gcp", "event.severity": "high"})

    def test_dominios_email_dns_edr_ot_firewall_proxy(self):
        r = parse_any("From: a@exemplo.invalid To: b@exemplo.invalid "
                      "Subject: Fatura spf=fail dkim=none")
        self.assertEqual(r.format, "email")
        self.assertEqual(r.event.fields["email.auth.spf"], "fail")
        for raw, domain in (
                ('{"dns_query":"evil.invalid","qtype":"TXT",'
                 '"src_ip":"10.0.0.20"}', "dns"),
                ('{"process_name":"powershell.exe","command_line":'
                 '"powershell -enc aQBmAA==","hostname":"ws-03"}', "edr"),
                ('{"message":"Modbus write coil to PLC-01",'
                 '"src_ip":"10.0.0.30"}', "ot"),
                ('{"src_ip":"203.0.113.10","dst_ip":"10.0.0.5",'
                 '"dport":22,"action":"deny"}', "firewall"),
                ('{"url":"https://exemplo.invalid/","user_agent":"curl",'
                 '"status_code":200,"src_ip":"10.0.0.9"}', "proxy")):
            r = parse_any(raw)
            self.assertTrue(r.ok)
            self.assertEqual(r.event.fields.get("ori.domain"), domain, raw)
        edr = parse_any('{"process_name":"powershell.exe","command_line":'
                        '"powershell -enc aQBmAA=="}')
        self.assertIn("T1059.001", edr.event.fields["threat.technique.id"])


class TestFluxos(unittest.TestCase):
    """parse_many: arquivo misto, CSV/TSV, wrappers JSON, XXE e quarentena sem crash."""
    def test_arquivo_misto_e_quarentena(self):
        batch = parse_many(FIX / "logs-mistos.log")
        self.assertEqual(batch.stats["quarantined"], 1)
        self.assertGreaterEqual(batch.stats["parsed"], 15)
        for fmt in ("json", "syslog_rfc3164", "syslog_rfc5424", "cef",
                    "leef", "key_value", "apache", "windows_event_xml",
                    "aws_cloudtrail", "azure", "gcp", "windows_event_json",
                    "email"):
            self.assertIn(fmt, batch.stats["by_format"], fmt)

    def test_csv_tsv_com_cabecalho(self):
        csv_batch = parse_many(FIX / "eventos.csv")
        self.assertEqual(csv_batch.stats["by_format"], {"csv": 2})
        self.assertEqual(csv_batch.events[0].fields["destination.port"], 22)
        tsv_batch = parse_many(FIX / "eventos.tsv")
        self.assertEqual(tsv_batch.stats["by_format"], {"tsv": 1})
        self.assertEqual(tsv_batch.events[0].fields["user.name"], "alice")

    def test_wrappers_json_e_jsonl(self):
        batch = parse_many(FIX / "cloudtrail.json")
        self.assertEqual(batch.stats["by_format"], {"aws_cloudtrail": 1})
        batch = parse_many('{"a":1}\n{"a":2}\n')
        self.assertEqual(batch.stats["parsed"], 2)
        batch = parse_many([{"src_ip": "203.0.113.10"}, "texto solto"])
        self.assertEqual(batch.stats["parsed"], 2)

    def test_xml_generico_e_xxe_quarentena(self):
        r = parse_any("<log><user>alice</user><src_ip>203.0.113.10</src_ip></log>")
        self.assertTrue(r.ok)
        self.assertEqual(r.event.fields["user.name"], "alice")
        r = parse_any('<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e "boom">]>'
                      "<x>&e;</x>")
        self.assertFalse(r.ok)
        self.assertIn("XXE", r.quarantine.reason)

    def test_quarentena_sem_crash(self):
        for raw in ("{quebrado", "", b"\x00\x01binario", "x" * 2_000_000):
            r = parse_any(raw)
            self.assertFalse(r.ok, repr(raw)[:40])
            self.assertIsNotNone(r.quarantine)

    def test_ip_invalido_preservado(self):
        r = parse_any('{"src_ip":"999.1.1.1","user":"alice"}')
        self.assertTrue(r.ok)
        self.assertNotIn("source.ip", r.event.fields)
        self.assertEqual(r.event.fields["ori.invalid.source.ip"], "999.1.1.1")


class TestSchemaETimestamps(unittest.TestCase):
    """SchemaRegistry/evolução, timestamps variados, detect_format e conector universal."""
    def test_schema_evolution(self):
        schema = SchemaRegistry()
        batch = parse_many(
            ['{"src_ip":"203.0.113.10","user":"alice"}',
             '{"src_ip":"203.0.113.11","campo_novo_xyz":"valor"}'],
            schema=schema)
        self.assertEqual(batch.stats["parsed"], 2)
        self.assertIn("campo_novo_xyz", schema.fields)
        self.assertEqual(
            batch.events[1].fields["campo_novo_xyz"], "valor")
        self.assertGreaterEqual(schema.version, 2)
        self.assertTrue(schema.summary()["fingerprint"])

    def test_timestamps_varios_formatos(self):
        cases = [
            ("2026-12-25T21:00:00Z", 21),
            ("2026-12-25 21:00:00", 21),
            ("25/12/2026 21:00:00", 21),
            ("25/Dec/2026:21:00:00 -0300", 0),
            (1798232400, None),          # epoch s
            (1798232400000, None),       # epoch ms
        ]
        for value, hour in cases:
            dt, _ = parse_timestamp_any(value)
            self.assertIsNotNone(dt, value)
            if hour is not None:
                self.assertEqual(dt.hour, hour, value)
        dt, assumed = parse_timestamp_any("2026-12-25 21:00:00",
                                          "America/Sao_Paulo")
        self.assertTrue(assumed)
        self.assertEqual(dt.hour, 0)  # 21h BRT = 00h UTC

    def test_detect_e_connector(self):
        self.assertEqual(detect_format("CEF:0|a|b").format, "cef")
        connector = UniversalConnector()
        events = list(connector.read(FIX / "logs-mistos.log"))
        self.assertGreaterEqual(len(events), 15)
        self.assertEqual(len(connector.quarantined), 1)
        self.assertIsNotNone(connector.schema.summary()["fingerprint"])


if __name__ == "__main__":
    unittest.main()
