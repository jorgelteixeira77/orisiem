"""Ingestão universal e normalização automática do ORI SIEM.

Código original. Aceita, com detecção automática por registro (formatos
podem vir misturados no mesmo arquivo/fluxo):

JSON, JSONL, syslog RFC 3164/5424, CEF, LEEF, CSV, TSV, XML (incl.
Windows Event), key=value, texto livre, Apache/Nginx, Windows Event
JSON, AWS CloudTrail, Azure, GCP e logs de firewall, proxy, DNS,
e-mail, EDR e OT/ICS.

Saída: ``Event`` com campos canônicos pontilhados (estilo ECS) +
projeção OCSF-like, severidade/MITRE inferidos, qualidade/confiança,
quarentena para registros inválidos/oversized/binários e registro de
schema com evolução (campo novo nunca quebra a ingestão: é preservado).
Sem rede, sem dependências externas (só stdlib).
"""
from __future__ import annotations

import csv
import hashlib
import io
import ipaddress
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Iterator
from urllib.parse import urlparse
from xml.etree import ElementTree

from .models import Event, flatten

SCHEMA_VERSION = "ori-1.0"
MAX_RECORD_BYTES = 1_000_000

SUPPORTED_FORMATS = (
    "json", "jsonl", "syslog_rfc5424", "syslog_rfc3164", "cef", "leef",
    "csv", "tsv", "xml", "windows_event_xml", "windows_event_json",
    "key_value", "text", "apache", "nginx", "aws_cloudtrail", "azure",
    "gcp", "firewall", "proxy", "dns", "email", "edr", "ot",
)


# ------------------------------------------------------------------ tipos
@dataclass
class Detection:
    """Resultado da detecção de formato: nome, confiança 0..1 e motivo."""
    format: str
    confidence: float  # 0..1
    reason: str = ""


@dataclass
class QuarantineRecord:
    """Registro rejeitado na ingestão, com formato, motivo e origem."""
    raw: str
    format: str
    reason: str
    source: str = "auto"

    def to_dict(self) -> dict[str, Any]:
        """Serializa a quarentena truncando o conteúdo bruto a 2000 caracteres."""
        return {"raw": self.raw[:2000], "format": self.format,
                "reason": self.reason, "source": self.source}


@dataclass
class ParseResult:
    """Resultado de parse_any: evento normalizado ou quarentena, formato, confiança e erros."""
    event: Event | None
    format: str
    confidence: float
    quarantine: QuarantineRecord | None = None
    errors: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        """True quando há evento parseado (não foi para a quarentena)."""
        return self.event is not None


@dataclass
class IngestBatch:
    """Lote de ingestão: eventos, registros em quarentena e estatísticas."""
    events: list[Event] = field(default_factory=list)
    quarantined: list[QuarantineRecord] = field(default_factory=list)
    stats: dict[str, Any] = field(default_factory=dict)


# ------------------------------------------------------------- timestamps
_MONTHS = {m: i + 1 for i, m in enumerate(
    ["jan", "feb", "mar", "apr", "may", "jun",
     "jul", "aug", "sep", "oct", "nov", "dec"])}
_TZ_ABBR = {"UTC": 0, "GMT": 0, "Z": 0, "BRT": -3, "BRST": -2,
            "EST": -5, "EDT": -4, "CST": -6, "PST": -8, "PDT": -7,
            "CET": 1, "CEST": 2}
_STRPTIME = (
    "%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z",
    "%Y-%m-%d %H:%M:%S.%f%z", "%Y-%m-%d %H:%M:%S%z",
    "%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S",
    "%Y/%m/%d %H:%M:%S", "%d/%m/%Y %H:%M:%S", "%d-%m-%Y %H:%M:%S",
    "%m/%d/%Y %H:%M:%S", "%d/%b/%Y:%H:%M:%S %z", "%d/%b/%Y:%H:%M:%S",
    "%b %d %H:%M:%S", "%b %d %Y %H:%M:%S", "%Y-%m-%d",
    "%d/%m/%Y", "%a %b %d %H:%M:%S %Y", "%Y%m%d%H%M%S",
)


def _tzinfo(name: str | None):
    """Resolve nome de fuso (UTC, deslocamento ±HH:MM ou ZoneInfo); desconhecido cai para UTC."""
    if not name or str(name).upper() in ("UTC", "GMT", "Z"):
        return timezone.utc
    text = str(name).strip()
    m = re.fullmatch(r"([+-])(\d{2}):?(\d{2})", text)
    if m:
        from datetime import timedelta
        sign = 1 if m.group(1) == "+" else -1
        return timezone(sign * timedelta(hours=int(m.group(2)),
                                         minutes=int(m.group(3))))
    try:
        from zoneinfo import ZoneInfo
        return ZoneInfo(text)
    except Exception:
        return timezone.utc


def parse_timestamp_any(value: Any, default_timezone: str = "UTC",
                        reference_year: int | None = None
                        ) -> tuple[datetime | None, bool]:
    """Retorna (datetime UTC, timezone_foi_assumido)."""
    if value is None or value == "":
        return None, False
    if isinstance(value, datetime):
        if value.tzinfo:
            return value.astimezone(timezone.utc), False
        return value.replace(tzinfo=_tzinfo(default_timezone)).astimezone(
            timezone.utc), True
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return _epoch(float(value)), False
    text = str(value).strip().strip('"').strip("[]")
    if re.fullmatch(r"\d+(\.\d+)?", text) and len(text.split(".")[0]) >= 9:
        return _epoch(float(text)), False
    iso = text.replace("Z", "+00:00") if text.endswith("Z") else text
    iso = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", iso)
    try:
        dt = datetime.fromisoformat(iso)
        if dt.tzinfo:
            return dt.astimezone(timezone.utc), False
        return dt.replace(tzinfo=_tzinfo(default_timezone)).astimezone(
            timezone.utc), True
    except ValueError:
        pass
    # abreviação de fuso no fim (BRT, EST...)
    assumed = False
    m = re.search(r"\s([A-Z]{2,4})$", text)
    tz = _tzinfo(default_timezone)
    if m and m.group(1) in _TZ_ABBR:
        from datetime import timedelta
        tz = timezone(timedelta(hours=_TZ_ABBR[m.group(1)]))
        text = text[:m.start()].strip()
    for fmt in _STRPTIME:
        try:
            dt = datetime.strptime(re.sub(r"\s+", " ", text), fmt)
        except ValueError:
            continue
        if dt.year == 1900:  # RFC3164 sem ano
            dt = dt.replace(year=reference_year or datetime.now(timezone.utc).year)
        if dt.tzinfo:
            return dt.astimezone(timezone.utc), False
        return dt.replace(tzinfo=tz).astimezone(timezone.utc), True
    return None, assumed


def _epoch(v: float) -> datetime:
    # s / ms / µs / ns por magnitude
    """Converte epoch em segundos/ms/µs/ns (pela magnitude) para datetime UTC."""
    while v > 10_000_000_000:
        v /= 1000.0
    return datetime.fromtimestamp(v, tz=timezone.utc)


_TS_IN_TEXT = re.compile(
    r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?"
    r"|\d{2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}:\d{2}(?:\s[+-]\d{4})?"
    r"|\d{2}/\d{2}/\d{4}\s\d{2}:\d{2}:\d{2}")


# ------------------------------------------------------- campos canônicos
def _norm_key(key: str) -> str:
    """Normaliza nome de campo para minúsculas com sublinhados (chave de alias)."""
    return re.sub(r"[^a-z0-9]+", "_", str(key).strip().lower()).strip("_")


_ALIASES_RAW = {
    "source.ip": "src_ip source_ip client_ip clientip remote_ip remoteip "
                 "src srcip sourceaddress source_address calleripaddress "
                 "caller_ip ip_src orig_ip src origip c_ip clientaddress "
                 "srcaddr sourceaddr",
    "destination.ip": "dst_ip dest_ip destination_ip dstip destip "
                      "dst destinationaddress destination_address server_ip "
                      "resp_ip dst respip s_ip dstaddr destinationaddr "
                      "target_ip",
    "source.port": "src_port source_port sport srcport client_port",
    "destination.port": "dst_port dest_port destination_port dport dstport "
                        "server_port resp_port",
    "source.mac": "src_mac source_mac smac",
    "destination.mac": "dst_mac destination_mac dmac",
    "user.name": "user username account actor_user_name targetusername "
                 "subjectusername user_name login userid user_id_name "
                 "principal_name caller accountname samaccountname "
                 "initiated_by_user usrname usr_name",
    "user.id": "user_id uid actor_id principal_id object_id",
    "user.domain": "user_domain domain_name logon_domain targetdomainname",
    "user.email": "user_email email_address upn userprincipalname",
    "host.name": "hostname host computer computername device_hostname "
                 "machine_name endpoint_name sensor_hostname devicename "
                 "workstation workstation_name",
    "host.ip": "host_ip device_ip agent_ip local_ip",
    "host.os.name": "os operating_system host_os platform os_name",
    "process.name": "process image exe process_name imagename "
                    "process_image application app_name program",
    "process.pid": "pid process_id processid",
    "process.parent.name": "parent_process parentimage parent_process_name",
    "process.parent.pid": "ppid parent_pid parentprocessid",
    "process.command_line": "command_line cmdline command commandline "
                            "process_command_line cmd",
    "process.executable": "executable process_path image_path file_path_exe",
    "file.name": "file_name filename file targetfilename",
    "file.path": "file_path filepath path target_path",
    "file.hash.sha256": "sha256 hash_sha256 file_sha256 sha_256",
    "file.hash.sha1": "sha1 hash_sha1 file_sha1",
    "file.hash.md5": "md5 hash_md5 file_md5",
    "file.size": "file_size filesize size_bytes",
    "url.full": "url uri request_uri full_url url_full request_url",
    "url.domain": "domain url_domain host_domain fqdn",
    "dns.question.name": "dns_query query_name qname dns_question "
                         "queried_domain domain_queried",
    "dns.question.type": "qtype query_type dns_type record_type",
    "dns.response.code": "rcode dns_rcode response_code_dns",
    "http.request.method": "method http_method request_method verb",
    "http.response.status_code": "status_code http_status statuscode "
                                 "response_status sc_status",
    "http.user_agent": "user_agent useragent ua http_user_agent",
    "http.request.referrer": "referrer referer http_referrer",
    "network.protocol": "protocol proto network_protocol ip_protocol "
                        "transport",
    "network.bytes": "bytes total_bytes bytes_total octets",
    "source.bytes": "bytes_out sent_bytes src_bytes bytes_sent",
    "destination.bytes": "bytes_in received_bytes dst_bytes bytes_received",
    "event.action": "action activity event_type eventtype operation "
                    "operationname operation_name event_name eventname "
                    "activity_name",
    "event.outcome": "outcome result status event_outcome disposition "
                     "verdict decision",
    "event.category": "category event_category log_category",
    "event.code": "event_id eventid event_code code signature_id rule_id "
                  "alert_id",
    "rule.name": "rule_name signature_name alert_name detection_name "
                 "threat_name malware_name",
    "log.level": "level severity log_level priority_name sev",
    "message": "msg message description log_message detail details reason",
    "observer.name": "observer sensor device_name appliance vendor_product",
    "observer.vendor": "vendor manufacturer product_vendor",
    "observer.product": "product product_name device_product",
    "cloud.provider": "cloud_provider provider cloudprovider",
    "cloud.account.id": "account_id aws_account_id subscription_id "
                        "project_id tenant_id accountid",
    "cloud.region": "region aws_region location cloud_region zone",
    "cloud.service.name": "service service_name event_source eventsource "
                          "resource_provider",
    "email.from.address": "sender mail_from from_address envelope_from",
    "email.to.address": "recipient mail_to to_address envelope_to rcpt",
    "email.subject": "subject email_subject",
    "email.message_id": "message_id email_message_id",
    "threat.technique.id": "technique_id mitre_technique_id attack_technique "
                           "techniqueid",
    "threat.tactic.name": "tactic mitre_tactic tactic_name",
    "vulnerability.id": "cve cve_id vulnerability_id vuln_id",
    "registry.path": "registry_key registry_path targetobject",
    "service.name": "service_name_win windows_service",
}
ALIASES: dict[str, str] = {}
for _canon, _names in _ALIASES_RAW.items():
    ALIASES[_norm_key(_canon)] = _canon
    for _n in _names.split():
        ALIASES.setdefault(_n, _canon)
# chaves já canônicas pontilhadas preservadas
_CANONICAL = set(_ALIASES_RAW) | {
    "@timestamp", "event.kind", "event.type", "event.severity",
    "event.dataset", "event.module", "event.provider", "event.reason",
    "event.duration", "tags", "labels", "related.ip", "related.user",
    "related.host", "related.hash", "network.direction",
    "network.transport", "source.nat.ip", "destination.nat.ip",
    "source.nat.port", "destination.nat.port", "user.roles",
    "host.id", "agent.name", "agent.type", "data_stream.dataset",
}
_TS_KEYS = ("@timestamp", "timestamp", "time", "event_time", "eventtime",
            "timegenerated", "time_generated", "event.created", "created",
            "created_at", "datetime", "date_time", "ts", "epoch",
            "receive_time", "generated_time", "start_time", "end_time",
            "systemtime", "rt", "devicereceipttime", "receipt_time",
            "log_time", "occurred_at", "observed_at", "first_seen")

_SEVERITY_WORDS = {
    "emergency": "critical", "emerg": "critical", "alert": "critical",
    "critical": "critical", "crit": "critical", "fatal": "critical",
    "severe": "critical", "error": "high", "err": "high",
    "warning": "medium", "warn": "medium", "notice": "low",
    "informational": "informational", "information": "informational",
    "info": "informational", "debug": "informational", "low": "low",
    "medium": "medium", "moderate": "medium", "high": "high",
    "default": "informational", "success": "informational",
    "failure": "medium", "audit_success": "informational",
    "audit_failure": "medium",
}
_SYSLOG_SEVERITY = ["critical", "critical", "critical", "high",
                    "medium", "low", "informational", "informational"]

_MITRE_RULES = (
    (r"brute|password spray|multiple.*failed.*logon|failed password",
     "T1110", "Credential Access"),
    (r"accepted password|successful logon|logon success|valid account",
     "T1078", "Persistence"),
    (r"powershell.*(-enc|encodedcommand|invoke-expression|iex|downloadstring)",
     "T1059.001", "Execution"),
    (r"\b(cmd\.exe|command prompt)\b", "T1059.003", "Execution"),
    (r"mimikatz|lsass.*dump|credential dump", "T1003", "Credential Access"),
    (r"ransom|encrypt.*files|\.locked\b", "T1486", "Impact"),
    (r"port scan|scan.*ports|nmap", "T1046", "Discovery"),
    (r"phish|spearphish", "T1566", "Initial Access"),
    (r"dns tunnel|dns exfil|txt record.*exfil", "T1071.004", "Command and Control"),
    (r"reverse shell|/dev/tcp/", "T1059", "Execution"),
    (r"new service|service installed|7045", "T1543.003", "Persistence"),
    (r"scheduled task|schtasks", "T1053.005", "Persistence"),
    (r"registry.*run key|runonce", "T1547.001", "Persistence"),
    (r"disable.*(defender|antivirus|firewall)|tamper", "T1562.001", "Defense Evasion"),
    (r"data exfil|exfiltrat", "T1041", "Exfiltration"),
    (r"modbus.*(write|coil|register)|dnp3.*control|s7.*stop|iec ?104.*command",
     "T0855", "Impair Process Control"),
)

_CATEGORY_BY_ACTION = (
    (r"logon|login|auth|password|mfa|token", "authentication"),
    (r"process|exec|powershell|command", "process"),
    (r"file|download|upload", "file"),
    (r"dns", "dns"),
    (r"http|web|proxy|url", "web"),
    (r"mail|email|smtp|phish", "email"),
    (r"deny|allow|connection|firewall|flow|nat", "network"),
    (r"malware|virus|threat|detect|alert", "malware"),
    (r"user|account|iam|role|policy", "iam"),
    (r"modbus|dnp3|scada|plc|ot\b|ics", "ot"),
    (r"vuln|cve|patch", "vulnerability"),
)

_OCSF = {  # categoria -> (class_uid, class_name, category_uid)
    "authentication": (3002, "Authentication", 3),
    "iam": (3001, "Account Change", 3),
    "network": (4001, "Network Activity", 4),
    "web": (4002, "HTTP Activity", 4),
    "dns": (4003, "DNS Activity", 4),
    "email": (4009, "Email Activity", 4),
    "process": (1007, "Process Activity", 1),
    "file": (1001, "File System Activity", 1),
    "malware": (2004, "Detection Finding", 2),
    "vulnerability": (2002, "Vulnerability Finding", 2),
    "ot": (4001, "Network Activity", 4),
}
_SEV_ID = {"informational": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}

_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b|\b(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}\b")
_URL_RE = re.compile(r"https?://[^\s\"'<>]+")
_EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+\.[\w.]+")
_HASH_RE = re.compile(r"\b[0-9a-fA-F]{64}\b|\b[0-9a-fA-F]{40}\b|\b[0-9a-fA-F]{32}\b")


def _coerce_int(value: Any) -> int | None:
    """Converte valor em int (aceita texto numérico); inválido devolve None."""
    try:
        return int(float(str(value).strip()))
    except (TypeError, ValueError):
        return None


def _valid_ip(value: Any) -> str | None:
    """Valida e normaliza um IP (sem colchetes); inválido devolve None."""
    try:
        return str(ipaddress.ip_address(str(value).strip().strip("[]")))
    except ValueError:
        return None


def normalize_severity(value: Any, fmt: str = "") -> str | None:
    """Mapeia severidade numérica (CEF 0–10 ou syslog 0–7) ou textual para o vocabulário canônico."""
    if value is None or value == "":
        return None
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        n = float(value)
        if fmt == "cef" or n > 7:  # CEF 0-10
            return ("informational" if n <= 1 else "low" if n <= 3 else
                    "medium" if n <= 6 else "high" if n <= 8 else "critical")
        if 0 <= n <= 7:  # syslog priority severity
            return _SYSLOG_SEVERITY[int(n)]
        return None
    text = str(value).strip().lower()
    if text in _SEVERITY_WORDS:
        return _SEVERITY_WORDS[text]
    if re.fullmatch(r"\d+(\.\d+)?", text):
        return normalize_severity(float(text), fmt)
    for word, sev in _SEVERITY_WORDS.items():
        if word in text:
            return sev
    return None


def _infer_action_outcome(fields: dict[str, Any], text: str) -> None:
    """Infere/normaliza event.action e event.outcome a partir dos campos e do texto, no local."""
    low = text.lower()
    action = str(fields.get("event.action") or "").lower()
    outcome = str(fields.get("event.outcome") or "").lower()
    if outcome in ("deny", "denied", "block", "blocked", "drop", "dropped",
                   "reject", "rejected", "fail", "failed", "failure",
                   "error", "unsuccessful"):
        fields["event.outcome"] = "failure"
        if not action:
            fields["event.action"] = ("connection_denied" if outcome in
                                      ("deny", "denied", "block", "blocked",
                                       "drop", "dropped", "reject", "rejected")
                                      else "failure")
    elif outcome in ("allow", "allowed", "permit", "permitted", "accept",
                     "accepted", "success", "successful", "ok", "pass",
                     "passed", "allowed_traffic"):
        fields["event.outcome"] = "success"
        if not action and outcome in ("allow", "allowed", "permit",
                                       "permitted", "accept", "accepted"):
            fields["event.action"] = "connection_allowed"
    if not fields.get("event.action"):
        for pattern, act, out in (
                (r"failed (password|logon|login)|logon failure|authentication failed",
                 "logon", "failure"),
                (r"accepted (password|publickey)|logon success|login success|"
                 r"successful logon", "logon", "success"),
                (r"\b(deny|denied|blocked|dropped)\b", "connection_denied", "failure"),
                (r"\b(allow|allowed|permitted)\b", "connection_allowed", "success"),
                (r"malware|virus detected|threat detected", "malware_detected", "failure"),
                (r"process (created|started)|new process", "process_started", "success"),
                (r"file (created|written|modified)", "file_modified", "success"),
                (r"dns query|query\[a+\]", "dns_query", "success")):
            if re.search(pattern, low):
                fields["event.action"] = act
                fields.setdefault("event.outcome", out)
                break
    elif action:
        fields["event.action"] = re.sub(r"[\s\-]+", "_", action)
        if "event.outcome" not in fields:
            if re.search(r"fail|deny|denied|block|drop|reject|error", action):
                fields["event.outcome"] = "failure"
            elif re.search(r"success|allow|accept|permit|ok$", action):
                fields["event.outcome"] = "success"


def normalize_fields(raw_fields: dict[str, Any], raw: Any, fmt: str,
                     confidence: float, source: str = "auto",
                     default_timezone: str = "UTC",
                     reference_year: int | None = None) -> Event:
    """Mapeia campos de qualquer parser p/ o schema canônico ORI/ECS/OCSF."""
    flat = flatten(raw_fields)
    fields: dict[str, Any] = {}
    unknown: dict[str, Any] = {}
    conflicts: list[str] = []
    ts_value: Any = None
    for key, value in flat.items():
        if value is None or value == "" or value == "-":
            continue
        nkey = _norm_key(key.split(".")[-1].split("@")[0])
        if key in _CANONICAL or _norm_key(key) in _TS_KEYS or nkey in _TS_KEYS:
            if _norm_key(key) in _TS_KEYS or nkey in _TS_KEYS:
                if ts_value is None:
                    ts_value = value
                continue
            canon = key
        else:
            canon = ALIASES.get(_norm_key(key)) or ALIASES.get(nkey)
        if canon:
            if canon in fields and fields[canon] != value:
                conflicts.append(canon)
                unknown[key] = value
            else:
                fields[canon] = value
        else:
            unknown[key] = value
    # preserva desconhecidos (schema evolution: nunca perde dado)
    for key, value in unknown.items():
        fields.setdefault(key, value)

    # timestamp
    ts, assumed_tz = parse_timestamp_any(ts_value, default_timezone,
                                         reference_year)
    if ts is None:
        m = _TS_IN_TEXT.search(str(fields.get("message") or raw or ""))
        if m:
            ts, assumed_tz = parse_timestamp_any(m.group(0), default_timezone,
                                                 reference_year)
    ts_missing = ts is None
    if ts_missing:
        ts = datetime.now(timezone.utc)

    text = " ".join(str(fields.get(k) or "") for k in
                    ("message", "event.action", "process.command_line",
                     "rule.name", "url.full"))
    _infer_action_outcome(fields, text)

    # validações/coerções
    invalid: list[str] = []
    for key in ("source.ip", "destination.ip", "host.ip",
                "source.nat.ip", "destination.nat.ip"):
        if key in fields:
            valid = _valid_ip(fields[key])
            if valid:
                fields[key] = valid
            else:
                invalid.append(key)
                fields[f"ori.invalid.{key}"] = fields.pop(key)
    for key in ("source.port", "destination.port", "process.pid",
                "process.parent.pid", "http.response.status_code",
                "network.bytes", "source.bytes", "destination.bytes",
                "file.size"):
        if key in fields:
            coerced = _coerce_int(fields[key])
            if coerced is None:
                invalid.append(key)
                fields[f"ori.invalid.{key}"] = fields.pop(key)
            else:
                fields[key] = coerced
    for key, size in (("file.hash.sha256", 64), ("file.hash.sha1", 40),
                      ("file.hash.md5", 32)):
        if key in fields:
            h = str(fields[key]).strip().lower()
            if re.fullmatch(r"[0-9a-f]{%d}" % size, h):
                fields[key] = h
            else:
                invalid.append(key)
                fields[f"ori.invalid.{key}"] = fields.pop(key)
    # usuário domínio\user ou user@dominio
    user = fields.get("user.name")
    if isinstance(user, str):
        if "\\" in user:
            domain, _, name = user.partition("\\")
            fields.setdefault("user.domain", domain)
            fields["user.name"] = name
        elif "@" in user and "user.email" not in fields:
            fields["user.email"] = user
            fields["user.name"] = user.split("@")[0]
            fields.setdefault("user.domain", user.split("@", 1)[1])
    if isinstance(fields.get("host.name"), str):
        fields["host.name"] = fields["host.name"].strip().lower()
    if fields.get("url.full") and "url.domain" not in fields:
        host = urlparse(str(fields["url.full"])).hostname
        if host:
            fields["url.domain"] = host
    # extração de entidades do texto quando faltam
    if "source.ip" not in fields:
        for cand in _IP_RE.findall(text):
            if _valid_ip(cand):
                fields["source.ip"] = _valid_ip(cand)
                break
    if "url.full" not in fields and (m := _URL_RE.search(text)):
        fields["url.full"] = m.group(0).rstrip(").,")
        host = urlparse(fields["url.full"]).hostname
        if host:
            fields.setdefault("url.domain", host)
    if "file.hash.sha256" not in fields:
        for cand in _HASH_RE.findall(text):
            key = {64: "file.hash.sha256", 40: "file.hash.sha1",
                   32: "file.hash.md5"}[len(cand)]
            fields.setdefault(key, cand.lower())

    # categoria / severidade / MITRE
    category = str(fields.get("event.category") or "").lower()
    if not category or category not in _OCSF:
        hay = (str(fields.get("event.action") or "") + " " + text).lower()
        category = next((c for pat, c in _CATEGORY_BY_ACTION
                         if re.search(pat, hay)), "generic")
        if category != "generic":
            fields["event.category"] = [category]
    else:
        fields["event.category"] = [category]
    fields.setdefault("event.kind", "event")
    if fields.get("event.action"):
        fields.setdefault("event.type", [str(fields["event.action"])])
    severity = normalize_severity(fields.pop("log.level", None), fmt) or \
        normalize_severity(fields.get("event.severity"), fmt)
    if not severity:
        severity = ("high" if re.search(r"malware|ransom|critical|exploit",
                                        text.lower()) else
                    "medium" if fields.get("event.outcome") == "failure"
                    else "informational")
    fields["event.severity"] = severity
    fields["log.level"] = severity

    techniques: list[str] = []
    existing = fields.get("threat.technique.id")
    if existing:
        techniques = [str(t).upper() for t in
                      (existing if isinstance(existing, list) else [existing])]
    tactics: list[str] = []
    for pattern, tid, tactic in _MITRE_RULES:
        if re.search(pattern, text.lower()) and tid not in techniques:
            techniques.append(tid)
            if tactic not in tactics:
                tactics.append(tactic)
    if techniques:
        fields["threat.technique.id"] = techniques
    if tactics and "threat.tactic.name" not in fields:
        fields["threat.tactic.name"] = tactics

    # projeção OCSF-like
    class_uid, class_name, cat_uid = _OCSF.get(
        category, (0, "Base Event", 0))
    fields["ocsf.class_uid"] = class_uid
    fields["ocsf.class_name"] = class_name
    fields["ocsf.category_uid"] = cat_uid
    fields["ocsf.severity_id"] = _SEV_ID[severity]
    fields["ocsf.time"] = int(ts.timestamp() * 1000)
    fields["ocsf.metadata.version"] = "1.0-ori-like"
    fields["ocsf.metadata.product.name"] = "ORI SIEM"

    # relacionados + qualidade/confiança
    related_ip = [fields[k] for k in ("source.ip", "destination.ip",
                                      "host.ip") if fields.get(k)]
    if related_ip:
        fields["related.ip"] = sorted(set(related_ip))
    if fields.get("user.name"):
        fields["related.user"] = [fields["user.name"]]
    if fields.get("host.name"):
        fields["related.host"] = [fields["host.name"]]
    entities = sum(1 for k in ("source.ip", "destination.ip", "user.name",
                               "host.name", "process.name", "url.full",
                               "dns.question.name", "file.hash.sha256")
                   if fields.get(k))
    # qualidade 0..1: confiança do parser + timestamp/entidades/ação/mensagem,
    # penalizando campos inválidos; teto de entidades evita inflar o score
    quality = round(max(0.0, min(1.0,
                        0.35 * confidence
                        + (0.0 if ts_missing else 0.2)
                        + min(entities, 4) * 0.07
                        + (0.1 if fields.get("event.action") else 0.0)
                        + (0.07 if fields.get("message") else 0.0)
                        - 0.08 * len(invalid))), 3)
    fields["ori.format"] = fmt
    fields["ori.parser"] = f"ori-{fmt}"
    fields["ori.confidence"] = round(confidence, 3)
    fields["ori.quality"] = quality
    fields["ori.schema_version"] = SCHEMA_VERSION
    fields["ori.timestamp_assumed_timezone"] = bool(assumed_tz or ts_missing)
    if invalid:
        fields["ori.invalid_fields"] = invalid
    if conflicts:
        fields["ori.schema.conflicts"] = conflicts
    fields["ori.unknown_field_count"] = len(unknown)
    if isinstance(raw, str) and raw.strip():
        fields.setdefault("log.original", raw.strip()[:4000])
    event = Event(fields=fields, timestamp=ts, source=source, raw=raw)
    return event


# ---------------------------------------------------------------- parsers
_KV_PAIR = re.compile(
    r"""([A-Za-z_][\w.\-]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s,;]+))""")
_SYSLOG5424 = re.compile(
    r"^<(\d{1,3})>1\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+"
    r"(\[(?:[^\]]|\](?!\s))*\](?:\s*\[[^\]]*\])*|-)\s?(.*)$", re.S)
_SYSLOG3164 = re.compile(
    r"^(?:<(\d{1,3})>)?([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(\S+)\s+([\w.\-/]+)(?:\[(\d+)\])?:\s*(.*)$", re.S)
_APACHE = re.compile(
    r'^(\S+) \S+ (\S+) \[([^\]]+)\] "(\S+) ([^"]*?) HTTP/[\d.]+" '
    r'(\d{3}) (\S+)(?: "([^"]*)" "([^"]*)")?')
_APACHE_ERR = re.compile(
    r"^\[([A-Z][a-z]{2} [A-Z][a-z]{2} \d+ [\d:]+(?:\.\d+)? \d{4})\] "
    r"\[([\w:]+)\](?: \[pid (\d+)[^\]]*\])?(?: \[client ([^\]]+)\])?\s*(.*)$")
_SYSLOG_ISO = re.compile(
    r"^(?:<\d{1,3}>)?(\d{4}-\d{2}-\d{2}T[\d:.]+(?:Z|[+-]\d{2}:?\d{2})?)\s+"
    r"(\S+)\s+([\w.\-/]+)(?:\[(\d+)\])?:\s*(.*)$", re.S)
_SSH_FAIL = re.compile(r"Failed password for (?:invalid user )?(\S+) from (\S+)")
_SSH_OK = re.compile(r"Accepted \w+ for (\S+) from (\S+)")


def _kv_fields(text: str) -> dict[str, Any]:
    """Extrai pares chave=valor (com aspas opcionais) de um texto."""
    out: dict[str, Any] = {}
    for m in _KV_PAIR.finditer(text):
        out[m.group(1)] = next(g for g in m.groups()[1:] if g is not None)
    return out


def _split_escaped(text: str, sep: str = "|") -> list[str]:
    """Divide por separador respeitando escapes com barra invertida (cabeçalho CEF)."""
    parts, cur, i = [], "", 0
    while i < len(text):
        if text[i] == "\\" and i + 1 < len(text):
            cur += text[i + 1]
            i += 2
        elif text[i] == sep:
            parts.append(cur)
            cur = ""
            i += 1
        else:
            cur += text[i]
            i += 1
    parts.append(cur)
    return parts


def _extension_kv(text: str) -> dict[str, Any]:
    """Extensão CEF/LEEF: chave=valor com espaços dentro do valor."""
    out: dict[str, Any] = {}
    starts = [(m.start(1), m.group(1))
              for m in re.finditer(r"(?:^|\s)([A-Za-z][\w]*)=", text)]
    for idx, (pos, key) in enumerate(starts):
        end = starts[idx + 1][0] if idx + 1 < len(starts) else len(text)
        value = text[pos + len(key) + 1:end].strip()
        out[key] = value.replace("\\=", "=").replace("\\n", "\n")
    return out


_CEF_MAP = {"src": "source.ip", "dst": "destination.ip", "spt": "source.port",
            "dpt": "destination.port", "suser": "user.name",
            "duser": "destination.user.name", "shost": "host.name",
            "dhost": "destination.host.name", "act": "event.action",
            "msg": "message", "rt": "timestamp", "proto": "network.protocol",
            "request": "url.full", "requestMethod": "http.request.method",
            "cs1": "cef.cs1", "fileHash": "file.hash.sha256",
            "fname": "file.name", "fsize": "file.size"}


def _parse_cef(line: str) -> dict[str, Any]:
    """Parseia linha CEF (cabeçalho + extensão chave=valor) para campos brutos."""
    body = line[line.index("CEF:") + 4:]
    parts = _split_escaped(body)
    while len(parts) < 8:
        parts.append("")
    # CEF:versao|vendor|product|deviceVersion|signature|name|severity|ext
    vendor, product, version, sig, name, sev = (parts[1:7] + [""] * 6)[:6]
    ext = "|".join(parts[7:]) if len(parts) > 7 else ""
    fields: dict[str, Any] = {
        "observer.vendor": vendor, "observer.product": product,
        "observer.version": version, "event.code": sig,
        "rule.name": name, "message": name, "log.level": sev,
        "event.dataset": "cef"}
    for key, value in _extension_kv(ext).items():
        fields[_CEF_MAP.get(key, key)] = value
    return fields


def _parse_leef(line: str) -> dict[str, Any]:
    """Parseia linha LEEF (extensão separada por tab ou |) para campos brutos."""
    body = line[line.index("LEEF:") + 5:]
    parts = body.split("|", 5)
    sep = "\t" if len(parts) > 5 and "\t" in parts[5] else "|"
    fields: dict[str, Any] = {"event.dataset": "leef"}
    if len(parts) >= 5:
        fields.update({"observer.vendor": parts[1] if len(parts) > 1 else "",
                       "observer.product": parts[2] if len(parts) > 2 else "",
                       "event.code": parts[4] if len(parts) > 4 else ""})
    ext = parts[5] if len(parts) > 5 else ""
    if sep == "\t":
        for chunk in ext.split("\t"):
            if "=" in chunk:
                k, _, v = chunk.partition("=")
                fields[_CEF_MAP.get(k.strip(), k.strip())] = v.strip()
    else:
        for k, v in _extension_kv(ext).items():
            fields[_CEF_MAP.get(k, k)] = v
    fields.setdefault("message", fields.get("event.code", "LEEF event"))
    return fields


def _parse_syslog(line: str) -> tuple[dict[str, Any], str] | None:
    """Parseia syslog RFC 5424, RFC 3164 ou ISO; devolve (campos, formato) ou None."""
    m = _SYSLOG5424.match(line)
    if m:
        pri, ts, host, app, pid, msgid, sd, msg = m.groups()
        fields: dict[str, Any] = {
            "timestamp": None if ts == "-" else ts,
            "host.name": None if host == "-" else host,
            "process.name": None if app == "-" else app,
            "process.pid": None if pid == "-" else pid,
            "event.code": None if msgid == "-" else msgid,
            "message": msg, "log.level": int(pri) % 8,
            "log.syslog.facility": int(pri) // 8,
            "event.dataset": "syslog"}
        for sd_id, params in re.findall(r"\[([\w@.\-]+)((?:\s+[\w\-]+=\"[^\"]*\")*)\]", sd or ""):
            for k, v in re.findall(r'([\w\-]+)="([^"]*)"', params):
                fields[f"syslog.structured_data.{sd_id}.{k}"] = v
        _enrich_message(fields)
        return fields, "syslog_rfc5424"
    m = _SYSLOG3164.match(line)
    if m:
        pri, ts, host, app, pid, msg = m.groups()
        fields = {"timestamp": ts, "host.name": host, "process.name": app,
                  "process.pid": pid, "message": msg,
                  "event.dataset": "syslog"}
        if pri:
            fields["log.level"] = int(pri) % 8
            fields["log.syslog.facility"] = int(pri) // 8
        _enrich_message(fields)
        return fields, "syslog_rfc3164"
    m = _SYSLOG_ISO.match(line)
    if m:
        ts, host, app, pid, msg = m.groups()
        fields = {"timestamp": ts, "host.name": host, "process.name": app,
                  "process.pid": pid, "message": msg,
                  "event.dataset": "syslog"}
        _enrich_message(fields)
        return fields, "syslog_rfc3164"
    return None


def _enrich_message(fields: dict[str, Any]) -> None:
    """Enriquece campos a partir da mensagem: SSH, chave=valor, OT/ICS e DNS."""
    msg = str(fields.get("message") or "")
    if fail := _SSH_FAIL.search(msg):
        fields.update({"event.action": "logon", "event.outcome": "failure",
                       "user.name": fail.group(1), "source.ip": fail.group(2)})
    elif ok := _SSH_OK.search(msg):
        fields.update({"event.action": "logon", "event.outcome": "success",
                       "user.name": ok.group(1), "source.ip": ok.group(2)})
    for k, v in _kv_fields(msg).items():
        fields.setdefault(k, v)
    low = msg.lower()
    if any(p in low for p in ("modbus", "dnp3", "s7comm", "iec 104",
                              "iec104", "bacnet", "opc ua", "scada", "plc")):
        fields.setdefault("event.category", "ot")
        fields.setdefault("event.dataset", "ot")
    if "query[" in low or "dns" in low:
        fields.setdefault("event.category", "dns")
        if q := re.search(r"query\[A+\]\s*'?([\w.\-]+)", msg):
            fields.setdefault("dns.question.name", q.group(1))


def _parse_apache(line: str) -> dict[str, Any] | None:
    """Parseia linha de acesso/erro Apache-Nginx para campos brutos, ou None se não casar."""
    m = _APACHE.match(line)
    if m:
        ip, user, ts, method, path, status, size, ref, ua = m.groups()
        return {"source.ip": ip, "user.name": None if user == "-" else user,
                "timestamp": ts, "http.request.method": method,
                "url.full": path, "http.response.status_code": status,
                "network.bytes": None if size == "-" else size,
                "http.request.referrer": ref, "http.user_agent": ua,
                "event.action": "http_request",
                "event.outcome": "failure" if int(status) >= 400 else "success",
                "event.category": "web", "event.dataset": "apache_nginx",
                "message": f"{method} {path} {status}"}
    m = _APACHE_ERR.match(line)
    if m:
        ts, module, pid, client, msg = m.groups()
        return {"timestamp": ts, "process.name": module,
                "process.pid": pid,
                "source.ip": (client or "").split(":")[0] or None,
                "message": msg, "event.dataset": "apache_error",
                "log.level": "error" if "error" in module else "warning"}
    return None


def _xml_to_fields(root: Any) -> dict[str, Any]:
    """Achata XML em campos pontilhados, promovendo campos de Windows Event e hashes."""
    fields: dict[str, Any] = {}

    def tag(el: Any) -> str:
        """Nome local da tag XML, sem o namespace."""
        return el.tag.rsplit("}", 1)[-1]

    def walk(el: Any, prefix: str) -> None:
        """Percorre a árvore XML coletando atributos e textos folha em campos."""
        name = f"{prefix}.{tag(el)}" if prefix else tag(el)
        for k, v in el.attrib.items():
            fields[f"{name}@{k.rsplit('}', 1)[-1]}"] = v
        text = (el.text or "").strip()
        if text and len(el) == 0:
            # Windows EventData/Data Name="X" -> campo X
            data_name = el.attrib.get("Name")
            if tag(el) == "Data" and data_name:
                fields[data_name] = text
            elif name in fields:
                fields[name] = [fields[name], text] if not isinstance(
                    fields[name], list) else fields[name] + [text]
            else:
                fields[name] = text
        for child in el:
            walk(child, name)

    walk(root, "")
    # Windows Event: promove System/* e EventData/*
    if tag(root) == "Event":
        fields.setdefault("event.dataset", "windows_event")
        for key in list(fields):
            leaf = key.rsplit(".", 1)[-1].split("@")[0]
            if ".System." in key or key.startswith("Event.System"):
                fields.setdefault(leaf, fields[key])
        mapping = {"EventID": "event.code", "Channel": "log.channel",
                   "Computer": "host.name", "Level": "log.level",
                   "Provider@Name": "observer.product",
                   "TimeCreated@SystemTime": "timestamp",
                   "TargetUserName": "user.name", "IpAddress": "source.ip",
                   "WorkstationName": "host.name", "ProcessName": "process.name",
                   "NewProcessName": "process.executable",
                   "CommandLine": "process.command_line",
                   "ParentProcessName": "process.parent.name",
                   "Image": "process.executable", "Hashes": "file.hash.raw"}
        for key, value in list(fields.items()):
            for suffix, canon in mapping.items():
                if key == suffix or key.endswith("." + suffix):
                    fields.setdefault(canon, value)
        hashes = str(fields.get("file.hash.raw") or "")
        for algo in ("SHA256", "SHA1", "MD5"):
            if hm := re.search(algo + r"=([0-9a-fA-F]+)", hashes):
                fields.setdefault(f"file.hash.{algo.lower()}", hm.group(1))
        code = str(fields.get("event.code") or "")
        win_actions = {"4624": ("logon", "success"), "4625": ("logon", "failure"),
                       "4634": ("logoff", "success"), "4688": ("process_started", "success"),
                       "4720": ("user_created", "success"),
                       "7045": ("service_installed", "success"),
                       "1102": ("audit_log_cleared", "success"),
                       "1": ("process_started", "success"),
                       "3": ("network_connection", "success"),
                       "22": ("dns_query", "success")}
        if code in win_actions:
            fields.setdefault("event.action", win_actions[code][0])
            fields.setdefault("event.outcome", win_actions[code][1])
        fields.setdefault("message", f"Windows Event {code}")
    return fields


def _json_subtype(data: dict[str, Any]) -> str:
    """Classifica dict JSON como CloudTrail/Azure/GCP/Windows Event ou json genérico."""
    keys = set(data)
    if {"eventSource", "eventName"} <= keys or "awsRegion" in keys:
        return "aws_cloudtrail"
    if "timeGenerated" in keys or ("operationName" in keys and
                                   "resourceId" in keys):
        return "azure"
    if {"insertId", "logName"} & keys and ("resource" in keys or
                                           "protoPayload" in keys or
                                           "jsonPayload" in keys):
        return "gcp"
    if ("EventID" in keys or "event_id" in keys) and \
            ("Channel" in keys or "Computer" in keys or "EventData" in keys):
        return "windows_event_json"
    return "json"


def _cloud_fields(data: dict[str, Any], fmt: str) -> dict[str, Any]:
    """Mapeia campos de CloudTrail/Azure/GCP/Windows Event JSON para nomes canônicos, sem Nones."""
    fields = dict(data)
    if fmt == "aws_cloudtrail":
        identity = data.get("userIdentity") or {}
        fields.update({
            "cloud.provider": "aws", "event.action": data.get("eventName"),
            "cloud.service.name": data.get("eventSource"),
            "cloud.region": data.get("awsRegion"),
            "cloud.account.id": data.get("recipientAccountId") or
            identity.get("accountId"),
            "source.ip": data.get("sourceIPAddress"),
            "user.name": identity.get("userName") or
            (identity.get("sessionContext") or {}).get("sessionIssuer", {}).get("userName"),
            "user.id": identity.get("principalId") or identity.get("arn"),
            "http.user_agent": data.get("userAgent"),
            "timestamp": data.get("eventTime"),
            "event.outcome": "failure" if data.get("errorCode") else "success",
            "event.reason": data.get("errorMessage") or data.get("errorCode"),
            "event.dataset": "aws_cloudtrail",
            "message": f"{data.get('eventSource')} {data.get('eventName')}"})
    elif fmt == "azure":
        identity = data.get("identity") or {}
        claims = identity.get("claims") or {}
        fields.update({
            "cloud.provider": "azure", "timestamp": data.get("timeGenerated")
            or data.get("time"),
            "event.action": data.get("operationName"),
            "cloud.service.name": data.get("resourceProvider") or
            data.get("category"),
            "cloud.account.id": data.get("subscriptionId") or
            data.get("tenantId"),
            "source.ip": data.get("callerIpAddress") or data.get("callerIp"),
            "user.name": claims.get("name") or data.get("caller") or
            identity.get("authorization", {}).get("evidence", {}).get("principalId"),
            "event.outcome": ("failure" if str(data.get("resultType", ""))
                              .lower() in ("failure", "failed", "error")
                              else "success"),
            "log.level": data.get("level"),
            "event.dataset": "azure",
            "message": str(data.get("operationName") or "Azure event")})
    elif fmt == "gcp":
        proto = data.get("protoPayload") or {}
        payload = data.get("jsonPayload") or {}
        auth = proto.get("authenticationInfo") or {}
        fields.update({
            "cloud.provider": "gcp", "timestamp": data.get("timestamp"),
            "event.action": proto.get("methodName") or payload.get("action"),
            "cloud.service.name": proto.get("serviceName") or
            (data.get("resource") or {}).get("type"),
            "cloud.account.id": (data.get("resource") or {}).get(
                "labels", {}).get("project_id"),
            "source.ip": (proto.get("requestMetadata") or {}).get("callerIp"),
            "user.name": auth.get("principalEmail") or payload.get("user"),
            "log.level": data.get("severity"),
            "event.outcome": "failure" if proto.get("status") else "success",
            "event.dataset": "gcp",
            "message": data.get("textPayload") or
            str(payload.get("message") or proto.get("methodName") or "GCP event")})
    elif fmt == "windows_event_json":
        system = data.get("System") or data
        event_data = data.get("EventData") or {}
        if isinstance(event_data, dict):
            fields.update(event_data)
        fields.update({
            "event.code": system.get("EventID") or data.get("EventID"),
            "host.name": system.get("Computer") or data.get("Computer"),
            "log.channel": system.get("Channel") or data.get("Channel"),
            "log.level": system.get("Level") or data.get("Level"),
            "timestamp": (system.get("TimeCreated") or {}).get("SystemTime")
            if isinstance(system.get("TimeCreated"), dict)
            else system.get("TimeCreated") or data.get("TimeCreated"),
            "user.name": event_data.get("TargetUserName") if isinstance(
                event_data, dict) else None,
            "source.ip": event_data.get("IpAddress") if isinstance(
                event_data, dict) else None,
            "event.dataset": "windows_event",
            "message": f"Windows Event {system.get('EventID') or data.get('EventID')}"})
        code = str(fields.get("event.code") or "")
        if code in ("4624", "4625"):
            fields.setdefault("event.action", "logon")
            fields.setdefault("event.outcome",
                              "success" if code == "4624" else "failure")
    return {k: v for k, v in fields.items() if v is not None}


def _domain_hint(fields: dict[str, Any], fmt: str) -> str:
    """Classifica firewall/proxy/dns/email/edr/ot pelo conteúdo."""
    keys = {_norm_key(k) for k in fields}
    text = " ".join(str(v) for v in fields.values()).lower()
    if fmt in ("aws_cloudtrail", "azure", "gcp", "windows_event_json",
               "windows_event_xml", "cef", "leef"):
        return fmt
    if {"dns_query", "qname", "query_name"} & keys or "dns query" in text:
        return "dns"
    if {"mail_from", "envelope_from", "subject", "message_id"} & keys or \
            re.search(r"\b(smtp|spf=|dkim=|dmarc=)\b", text):
        return "email"
    if any(p in text for p in ("modbus", "dnp3", "s7comm", "iec104",
                               "iec 104", "bacnet", "opc ua")):
        return "ot"
    if {"process_name", "image", "command_line", "sha256", "parent_process"} & keys:
        return "edr"
    if {"url", "user_agent", "http_method", "status_code"} & keys:
        return "proxy"
    if {"src_ip", "dst_ip", "dport", "action"} <= keys or \
            re.search(r"\b(deny|allow|drop)\b.*\b\d+\.\d+\.\d+\.\d+\b", text):
        return "firewall"
    return fmt


def _email_fields(line: str) -> dict[str, Any]:
    """Extrai cabeçalhos e autenticação (SPF/DKIM/DMARC) de um registro de e-mail."""
    fields: dict[str, Any] = {"event.category": "email",
                              "event.dataset": "email"}
    for name, canon in (("From", "email.from.address"),
                        ("To", "email.to.address"),
                        ("Subject", "email.subject"),
                        ("Message-ID", "email.message_id"),
                        ("Date", "timestamp")):
        if m := re.search(rf"(?:^|\s){name}:\s*([^\n;]+)", line, re.I):
            value = m.group(1).strip()
            if canon.endswith("address") and (em := _EMAIL_RE.search(value)):
                value = em.group(0)
            fields[canon] = value
    for proto in ("spf", "dkim", "dmarc"):
        if m := re.search(rf"{proto}=(\w+)", line, re.I):
            fields[f"email.auth.{proto}"] = m.group(1).lower()
    if m := _IP_RE.search(line):
        fields.setdefault("source.ip", m.group(0))
    fields["message"] = fields.get("email.subject") or line[:200]
    fields.setdefault("event.action", "email_received")
    return fields


def detect_format(raw: Any, filename: str | None = None) -> Detection:
    """Detecta o formato de um registro (dict, lista ou texto) com confiança e motivo."""
    if isinstance(raw, dict):
        return Detection(_json_subtype(raw), 0.98, "objeto JSON")
    if isinstance(raw, (list, tuple)):
        return Detection("json", 0.9, "lista JSON")
    text = str(raw).strip()
    if not text:
        return Detection("text", 0.0, "vazio")
    suffix = Path(filename).suffix.lower() if filename else ""
    if text.startswith("CEF:") or "|CEF:" in text[:80]:
        return Detection("cef", 0.99, "cabeçalho CEF")
    if text.startswith("LEEF:"):
        return Detection("leef", 0.99, "cabeçalho LEEF")
    if _SYSLOG5424.match(text) or _SYSLOG3164.match(text) or _SYSLOG_ISO.match(text):
        return Detection("syslog_rfc5424" if _SYSLOG5424.match(text)
                         else "syslog_rfc3164", 0.98, "syslog")
    if text.startswith("<") and re.search(r"<\?xml|<Event[\s>]|<[\w:.-]+[\s>/]",
                                          text):
        if "<Event" in text and ("EventData" in text or "System" in text):
            return Detection("windows_event_xml", 0.98, "Windows Event XML")
        return Detection("xml", 0.95, "XML")
    if text[0] in "{[":
        try:
            data = json.loads(text)
            if isinstance(data, dict):
                return Detection(_json_subtype(data), 0.98, "JSON válido")
            return Detection("json", 0.95, "JSON válido")
        except json.JSONDecodeError:
            return Detection("json", 0.4, "parece JSON mas inválido")
    if _SYSLOG5424.match(text):
        return Detection("syslog_rfc5424", 0.98, "RFC 5424")
    if _SYSLOG3164.match(text):
        return Detection("syslog_rfc3164", 0.95, "RFC 3164")
    if _APACHE.match(text) or _APACHE_ERR.match(text):
        return Detection("apache", 0.95, "Apache/Nginx access/error")
    if re.search(r"(?:^|\s)(From|To|Subject|Message-ID):", text) and \
            _EMAIL_RE.search(text):
        return Detection("email", 0.85, "cabeçalhos de e-mail")
    kv = _kv_fields(text)
    if len(kv) >= 2:
        return Detection("key_value", min(0.95, 0.6 + 0.08 * len(kv)),
                         f"{len(kv)} pares chave=valor")
    if "\t" in text and len(text.split("\t")) >= 3:
        return Detection("tsv", 0.8, "colunas separadas por tab")
    if text.count(",") >= 2 or text.count(";") >= 2:
        return Detection("csv", 0.65, "colunas separadas por vírgula/;")
    if suffix == ".jsonl":
        return Detection("jsonl", 0.7, "extensão .jsonl")
    return Detection("text", 0.55, "texto livre")


def _quarantine(raw: Any, fmt: str, reason: str, source: str,
                confidence: float = 0.0) -> ParseResult:
    """Monta ParseResult de quarentena com motivo, sem evento."""
    text = raw if isinstance(raw, str) else json.dumps(raw, default=str)
    return ParseResult(None, fmt, confidence,
                       QuarantineRecord(text, fmt, reason, source),
                       [reason])


def parse_any(raw: Any, source: str = "auto",
              default_timezone: str = "UTC",
              reference_year: int | None = None,
              filename: str | None = None,
              max_bytes: int = MAX_RECORD_BYTES) -> ParseResult:
    """Detecta o formato de UM registro e normaliza. Nunca levanta."""
    try:
        if isinstance(raw, bytes):
            if b"\x00" in raw:
                return _quarantine(repr(raw[:200]), "binary",
                                   "registro binário (NUL)", source)
            raw = raw.decode("utf-8", errors="replace")
        if isinstance(raw, str):
            if len(raw.encode("utf-8", "replace")) > max_bytes:
                return _quarantine(raw[:200], "oversized",
                                   f"registro > {max_bytes} bytes", source)
            if "\x00" in raw:
                return _quarantine(repr(raw[:200]), "binary",
                                   "registro binário (NUL)", source)
            if not raw.strip():
                return _quarantine(raw, "text", "registro vazio", source)
        det = detect_format(raw, filename)
        fmt, fields = det.format, None
        if isinstance(raw, dict):
            forced = raw.pop("__ori_format", None) if "__ori_format" in raw else None
            if forced:
                fmt = forced
                det = Detection(fmt, 0.9, "cabeçalho delimitado")
            fields = _cloud_fields(raw, fmt) if fmt not in ("json", "csv", "tsv") else dict(raw)
        elif isinstance(raw, (list, tuple)):
            return _quarantine(raw, "json",
                               "lista JSON: use parse_many p/ desembrulhar",
                               source, det.confidence)
        else:
            text = str(raw).strip()
            if fmt in ("json", "jsonl", "aws_cloudtrail", "azure", "gcp",
                       "windows_event_json"):
                try:
                    data = json.loads(text)
                except json.JSONDecodeError as exc:
                    return _quarantine(text, fmt, f"JSON inválido: {exc.msg}",
                                       source, det.confidence)
                if not isinstance(data, dict):
                    fields = {"message": str(data), "value": data}
                else:
                    fmt = _json_subtype(data)
                    fields = _cloud_fields(data, fmt) if fmt != "json" \
                        else dict(data)
            elif fmt == "cef":
                fields = _parse_cef(text)
            elif fmt == "leef":
                fields = _parse_leef(text)
            elif fmt in ("syslog_rfc5424", "syslog_rfc3164"):
                parsed = _parse_syslog(text)
                fields = parsed[0] if parsed else {"message": text}
            elif fmt == "apache":
                fields = _parse_apache(text) or {"message": text}
                if "nginx" in text.lower():
                    fmt = "nginx"
            elif fmt in ("xml", "windows_event_xml"):
                if re.search(r"<!DOCTYPE|<!ENTITY", text, re.I):
                    return _quarantine(text, fmt,
                                       "XML com DOCTYPE/ENTITY recusado (XXE)",
                                       source, det.confidence)
                try:
                    root = ElementTree.fromstring(text)
                except ElementTree.ParseError as exc:
                    return _quarantine(text, fmt, f"XML inválido: {exc}",
                                       source, det.confidence)
                fields = _xml_to_fields(root)
                if fmt == "xml" and fields.get("event.dataset") == "windows_event":
                    fmt = "windows_event_xml"
            elif fmt == "email":
                fields = _email_fields(text)
            elif fmt == "key_value":
                fields = _kv_fields(text)
                fields.setdefault("message", text)
                _enrich_message(fields)
            elif fmt in ("csv", "tsv"):
                delim = "\t" if fmt == "tsv" else (";" if text.count(";") >
                                                   text.count(",") else ",")
                row = next(csv.reader(io.StringIO(text), delimiter=delim), [])
                fields = {f"col{i + 1}": v for i, v in enumerate(row)}
                fields["message"] = text
            else:  # texto livre
                fields = {"message": text}
                _enrich_message(fields)
                if em := _EMAIL_RE.search(text):
                    fields.setdefault("user.email", em.group(0))
        assert fields is not None
        domain = _domain_hint(fields, fmt)
        event = normalize_fields(fields, raw, fmt, det.confidence, source,
                                 default_timezone, reference_year)
        if domain != fmt:
            event.fields["ori.domain"] = domain
            event.fields.setdefault("event.dataset", domain)
            if domain == "ot":
                event.fields["event.category"] = ["ot"]
            elif domain in ("dns", "email", "web", "network"):
                event.fields.setdefault("event.category", [domain])
        return ParseResult(event, fmt, det.confidence)
    except Exception as exc:  # ingestão nunca derruba o pipeline
        return _quarantine(raw, "unknown", f"erro de parser: {exc}", source)


_WRAPPER_KEYS = ("Records", "records", "value", "entries", "events",
                 "logs", "items", "results", "data")


def _unwrap(data: Any) -> list[Any] | None:
    """Desembrulha lista de registros de array ou dict wrapper conhecido; senão None."""
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        for key in _WRAPPER_KEYS:
            if isinstance(data.get(key), list) and data[key] and \
                    isinstance(data[key][0], dict):
                return data[key]
    return None


def parse_many(data: Any, source: str = "auto",
               default_timezone: str = "UTC",
               reference_year: int | None = None,
               filename: str | None = None,
               schema: "SchemaRegistry | None" = None) -> IngestBatch:
    """Arquivo/texto/bytes/iterável -> eventos + quarentena + stats.

    Linhas podem misturar formatos; JSON multilinha, array JSON,
    wrappers CloudTrail/Azure/GCP, XML com vários <Event> e CSV/TSV
    com cabeçalho são desembrulhados automaticamente.
    """
    batch = IngestBatch()
    records: list[Any] = []
    if isinstance(data, (str, Path)) and "\n" not in str(data) \
            and len(str(data)) < 4096 and Path(str(data)).exists():
        filename = filename or Path(str(data)).name
        text = Path(str(data)).read_text(encoding="utf-8", errors="replace")
        records = _split_records(text, filename)
    elif isinstance(data, bytes):
        records = _split_records(data.decode("utf-8", "replace"), filename)
    elif isinstance(data, str):
        records = _split_records(data, filename)
    elif isinstance(data, dict):
        records = _unwrap(data) or [data]
    elif isinstance(data, Iterable):
        for item in data:
            if isinstance(item, str) and ("\n" in item.strip()):
                records.extend(_split_records(item, filename))
            else:
                records.append(item)
    else:
        records = [data]

    by_format: dict[str, int] = {}
    for record in records:
        if isinstance(record, str) and not record.strip():
            continue
        unwrapped = _unwrap(record) if isinstance(record, (dict, list)) \
            else None
        items = unwrapped if unwrapped is not None else [record]
        for item in items:
            result = parse_any(item, source, default_timezone,
                               reference_year, filename)
            by_format[result.format] = by_format.get(result.format, 0) + 1
            if result.event is not None:
                if schema is not None:
                    schema.observe(result.event)
                batch.events.append(result.event)
            elif result.quarantine is not None:
                batch.quarantined.append(result.quarantine)
    batch.stats = {
        "total": len(batch.events) + len(batch.quarantined),
        "parsed": len(batch.events),
        "quarantined": len(batch.quarantined),
        "by_format": by_format,
        "avg_quality": round(sum(e.fields.get("ori.quality", 0)
                                 for e in batch.events) /
                             len(batch.events), 3) if batch.events else 0.0,
    }
    if schema is not None:
        batch.stats["schema"] = schema.summary()
    return batch


def _split_records(text: str, filename: str | None) -> list[Any]:
    """Divide texto em registros: JSON inteiro, XML, CSV/TSV com cabeçalho ou uma linha por registro."""
    stripped = text.strip()
    if not stripped:
        return []
    # JSON inteiro (objeto/array/wrapper multilinha)
    if stripped[0] in "{[":
        try:
            data = json.loads(stripped)
            return _unwrap(data) or [data]
        except json.JSONDecodeError:
            pass  # pode ser JSONL: cai p/ linhas
    # XML: vários <Event> ou documento único
    if stripped.startswith("<") and ("<?xml" in stripped[:100] or
                                     stripped.startswith("<Event") or
                                     re.match(r"<[\w:.-]+[\s>]", stripped)):
        events = re.findall(r"<Event[\s>].*?</Event>", stripped, re.S)
        if len(events) > 1:
            return events
        if "\n<" not in stripped[1:] or stripped.count("\n<") < 2:
            return [stripped]
        # XML por linha (cada linha um documento)
        lines = [ln.strip() for ln in stripped.splitlines() if ln.strip()]
        if all(ln.startswith("<") for ln in lines):
            return lines
        return [stripped]
    lines = [ln for ln in text.splitlines() if ln.strip()]
    if not lines:
        return []
    # CSV/TSV com cabeçalho
    first = lines[0]
    for delim, fmt in (("\t", "tsv"), (";", "csv"), (",", "csv")):
        if delim in first and len(lines) > 1:
            header = [h.strip() for h in first.split(delim)]
            looks_header = all(re.fullmatch(r"[\w .\-/@]+", h or "x")
                               for h in header) and \
                any(_norm_key(h) in ALIASES or _norm_key(h) in _TS_KEYS
                    for h in header)
            if looks_header:
                reader = csv.DictReader(io.StringIO(text), delimiter=delim)
                return [{**dict(row), "__ori_format": fmt} for row in reader if any(row.values())]
            break
    # JSONL / linhas mistas: 1 registro por linha
    return lines


# --------------------------------------------------------- schema registry
class SchemaRegistry:
    """Evolução de schema: campo novo é registrado, nunca quebra.

    Acompanha campos/tipos/contagens, conflitos de tipo e gera
    fingerprint + versão incremental quando o schema muda.
    """

    def __init__(self) -> None:
        """Inicia o registro de schema vazio (versão, fingerprint e contadores zerados)."""
        self.fields: dict[str, dict[str, Any]] = {}
        self.version = 0
        self.events_seen = 0
        self._fingerprint = ""

    def observe(self, event: Event) -> dict[str, Any]:
        """Registra campos/tipos do evento, anota novidades/conflitos nele e devolve o resumo da observação."""
        self.events_seen += 1
        new_fields: list[str] = []
        type_conflicts: list[str] = []
        for key, value in event.fields.items():
            if key.startswith("ori."):
                continue
            vtype = type(value).__name__
            info = self.fields.get(key)
            if info is None:
                self.fields[key] = {"types": {vtype}, "count": 1,
                                    "first_seen_event": self.events_seen}
                new_fields.append(key)
            else:
                info["count"] += 1
                if vtype not in info["types"]:
                    info["types"].add(vtype)
                    type_conflicts.append(key)
        if new_fields:
            self.version += 1
            blob = json.dumps(sorted(self.fields), default=str)
            self._fingerprint = hashlib.sha256(blob.encode()).hexdigest()[:16]
        event.fields["ori.schema.fingerprint"] = self._fingerprint
        event.fields["ori.schema.registry_version"] = self.version
        if new_fields:
            event.fields["ori.schema.new_fields"] = new_fields
        if type_conflicts:
            event.fields["ori.schema.type_conflicts"] = type_conflicts
        return {"new_fields": new_fields, "type_conflicts": type_conflicts,
                "version": self.version, "fingerprint": self._fingerprint}

    def summary(self) -> dict[str, Any]:
        """Resumo do schema: versão, fingerprint, eventos vistos e campos com tipos/contagens."""
        return {"version": self.version, "fingerprint": self._fingerprint,
                "events_seen": self.events_seen,
                "field_count": len(self.fields),
                "fields": {k: {"types": sorted(v["types"]),
                               "count": v["count"]}
                           for k, v in sorted(self.fields.items())}}


# --------------------------------------------------------------- conector
class UniversalConnector:
    """Aceita qualquer formato (misturado) de arquivo/texto/iterável."""

    name = "universal"

    def __init__(self, default_timezone: str = "UTC",
                 reference_year: int | None = None,
                 track_schema: bool = True):
        """Configura fuso padrão, ano de referência e acompanhamento de schema."""
        self.default_timezone = default_timezone
        self.reference_year = reference_year
        self.schema = SchemaRegistry() if track_schema else None
        self.last_batch: IngestBatch | None = None

    def read_batch(self, source: Any) -> IngestBatch:
        """Lê a fonte (arquivo/texto/iterável) como lote e guarda em last_batch."""
        filename = Path(str(source)).name if isinstance(
            source, (str, Path)) and "\n" not in str(source) \
            and len(str(source)) < 4096 and Path(str(source)).exists() else None
        self.last_batch = parse_many(
            source, source=self.name,
            default_timezone=self.default_timezone,
            reference_year=self.reference_year, filename=filename,
            schema=self.schema)
        return self.last_batch

    def read(self, source: Any) -> Iterator[Event]:
        """Gera os eventos normalizados da fonte, descartando a quarentena (ver last_batch)."""
        yield from self.read_batch(source).events

    @property
    def quarantined(self) -> list[QuarantineRecord]:
        """Registros em quarentena do último lote lido (vazio se nenhum)."""
        return self.last_batch.quarantined if self.last_batch else []
