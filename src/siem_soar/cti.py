"""CTI (Cyber Threat Intelligence) original — IOCs offline, sem rede.

Ingestão de indicadores de comprometimento (IOC) em três formatos
locais — JSON/JSONL genérico, CSV e um subconjunto "STIX-like"
(bundle com objetos ``indicator``/SCO, padrão STIX 2.x simplificado) —
com normalização/validação, deduplicação com fusão de confiança,
expiração (validade + TTL padrão por tipo + decaimento), allowlist
anti-falso-positivo e casamento (match) contra eventos normalizados.

Princípios de segurança (mesmos do resto do MVP):
- **Nenhuma rede**: nada aqui busca URL/feed externo; ``load_file``
  recusa ``http(s)://``. Feed remoto, se um dia existir, entra por
  conector próprio com credencial em cofre — fora deste módulo.
- **Sem eval/exec**: padrão STIX é extraído só com regex restrita;
  entrada hostil vira item rejeitado (quarentena), nunca exceção
  não tratada nem código executado.
- **Limites anti-DoS**: tamanho de entrada, nº de indicadores,
  comprimento de valor/tag/fonte e nº de erros guardados são tetos.
- **Validação estrita por tipo** (``ipaddress``, IDNA, hash hex,
  URL http/https sem credencial embutida): IOC inválido não entra,
  para não gerar match/alertas falsos no SOC.
- Indicador **expirado, revogado, ainda não válido ou abaixo do
  limiar de confiança efetiva não casa**. Allowlist vence IOC.

Confiança: 0–100. Entrada ``<= 1`` é fração (0.85 → 85); ``> 1`` é
percentual. Dedupe por ``(tipo, valor normalizado)``: fontes distintas
combinam por "OU probabilístico" ``100·(1−∏(1−ci/100))`` (duas fontes
a 50 → 75); reingerir a *mesma* fonte é idempotente (guarda-se a
confiança por fonte, sem inflar). A confiança *efetiva* decai com
meia-vida por tipo a partir de ``last_seen`` — IOC velho perde força
antes de expirar de vez.

Código original, somente biblioteca padrão. Licença proposta Apache-2.0.
"""
from __future__ import annotations

import csv
import io
import ipaddress
import json
import math
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import urlsplit, urlunsplit

from .models import Alert, Event, flatten, parse_timestamp

# ------------------------------------------------------------------ limites
MAX_INPUT_BYTES = 10 * 1024 * 1024      # 10 MiB por ingestão
MAX_INDICATORS = 100_000                # teto por ingestão
MAX_VALUE_LEN = 2_048
MAX_TAGS, MAX_TAG_LEN, MAX_SOURCE_LEN = 20, 64, 128
MAX_ERRORS_KEPT = 100                   # erros além disso só contam
MAX_TEXT_SCAN = 8_192                   # chars varridos por campo de texto

IOC_TYPES = ("ipv4", "ipv6", "ipv4-cidr", "ipv6-cidr", "domain", "url",
             "email", "md5", "sha1", "sha256", "sha512")

# TTL padrão (dias) quando a fonte não informa expiração, e meia-vida
# (dias) do decaimento de confiança. Hash de malware envelhece devagar;
# IP/URL de C2 rotacionam rápido — por isso expiram antes.
DEFAULT_TTL_DAYS = {"ipv4": 30, "ipv6": 30, "ipv4-cidr": 30, "ipv6-cidr": 30,
                    "domain": 90, "url": 30, "email": 90, "md5": 365,
                    "sha1": 365, "sha256": 365, "sha512": 365}
HALF_LIFE_DAYS = {"ipv4": 30.0, "ipv6": 30.0, "ipv4-cidr": 30.0, "ipv6-cidr": 30.0,
                  "domain": 90.0, "url": 30.0, "email": 90.0, "md5": 365.0,
                  "sha1": 365.0, "sha256": 365.0, "sha512": 365.0}
_HASH_LEN = {"md5": 32, "sha1": 40, "sha256": 64, "sha512": 128}

_TYPE_ALIASES = {
    "ip": None, "ipv4-addr": "ipv4", "ipv6-addr": "ipv6",
    "ip-dst": None, "ip-src": None, "domain-name": "domain",
    "hostname": "domain", "fqdn": "domain", "email-addr": "email",
    "e-mail": "email", "mail": "email", "uri": "url", "link": "url",
    "file-hash": None, "hash": None, "cidr": None,
}
_STIX_SCO = {"ipv4-addr": "ipv4", "ipv6-addr": "ipv6", "domain-name": "domain",
             "url": "url", "email-addr": "email"}
_STIX_HASH = {"MD5": "md5", "SHA-1": "sha1", "SHA-256": "sha256", "SHA-512": "sha512"}
_STIX_CONTEXT = {"attack-pattern", "campaign", "course-of-action", "grouping",
                 "identity", "infrastructure", "intrusion-set", "location",
                 "malware", "malware-analysis", "marking-definition", "note",
                 "observed-data", "opinion", "relationship", "report",
                 "threat-actor", "tool", "vulnerability"}


class CtiError(ValueError):
    """Erro de validação/ingestão CTI (item ou entrada inteira)."""


def _now() -> datetime:
    """Instante atual em UTC (relógio padrão do módulo)."""
    return datetime.now(timezone.utc)


def _aware(dt: datetime | None) -> datetime | None:
    """Garante datetime com fuso (assume UTC se ingênuo); None passa direto."""
    if dt is None:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


# ------------------------------------------------------------- normalização
_DEFANG = [("[.]", "."), ("(.)", "."), ("{.}", "."), ("[@]", "@"),
           ("[at]", "@"), ("(at)", "@"), ("[:]", ":"), ("[://]", "://")]


def refang(value: str) -> str:
    """Desfaz defang comum de relatório (``hxxp://a[.]b`` → URL real).

    Só substituições textuais fixas — nunca interpreta o conteúdo.
    """
    text = value.strip().strip("'\"<>")
    low = text.lower()
    for bad, good in (("hxxps://", "https://"), ("hxxp://", "http://"),
                      ("hxxps[://]", "https://"), ("hxxp[://]", "http://")):
        if low.startswith(bad):
            text = good + text[len(bad):]
            break
    for bad, good in _DEFANG:
        text = text.replace(bad, good)
    text = re.sub(r"\s*\[\.\]\s*", ".", text)
    return text.strip()


def _norm_domain(value: str) -> str:
    """Valida e normaliza domínio (minúsculas, IDNA, curinga *. opcional); inválido levanta CtiError."""
    text = refang(value).lower().rstrip(".")
    wildcard = text.startswith("*.")
    if wildcard:
        text = text[2:]
    if not text or len(text) > 253 or any(c in text for c in " /\\:@_"):
        raise CtiError(f"domínio inválido: {value!r}")
    try:
        ipaddress.ip_address(text)
        raise CtiError(f"domínio é um IP: {value!r}")
    except ValueError as exc:
        if "é um IP" in str(exc):
            raise
    labels = text.split(".")
    if len(labels) < 2:
        raise CtiError(f"domínio sem TLD: {value!r}")
    out = []
    for label in labels:
        if not label or len(label) > 63 or label.startswith("-") or label.endswith("-"):
            raise CtiError(f"rótulo de domínio inválido: {value!r}")
        try:
            ascii_label = label.encode("idna").decode("ascii")
        except (UnicodeError, ValueError) as exc:
            raise CtiError(f"domínio IDNA inválido: {value!r}") from exc
        if not re.fullmatch(r"[a-z0-9-]+", ascii_label):
            raise CtiError(f"rótulo de domínio inválido: {value!r}")
        out.append(ascii_label)
    if out[-1].isdigit():
        raise CtiError(f"TLD numérico inválido: {value!r}")
    return ("*." if wildcard else "") + ".".join(out)


def _norm_url(value: str) -> str:
    """Valida e normaliza URL http/https (host normalizado, sem credencial, porta padrão e fragmento removidos)."""
    text = refang(value)
    if any(ord(c) < 0x20 or c == " " for c in text):
        raise CtiError(f"URL com espaço/controle: {value!r}")
    parts = urlsplit(text)
    if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
        raise CtiError(f"URL exige http/https e host: {value!r}")
    if parts.username or parts.password:
        # credencial embutida em IOC é vazamento/isca — não armazenar
        raise CtiError("URL com credencial embutida recusada")
    host = parts.hostname.lower()
    try:
        host = str(ipaddress.ip_address(host))
        host_disp = f"[{host}]" if ":" in host else host
    except ValueError:
        host_disp = _norm_domain(host)
    try:
        port = parts.port
    except ValueError as exc:
        raise CtiError(f"URL com porta inválida: {value!r}") from exc
    default = 443 if parts.scheme.lower() == "https" else 80
    netloc = host_disp + (f":{port}" if port and port != default else "")
    path = parts.path or "/"
    return urlunsplit((parts.scheme.lower(), netloc, path, parts.query, ""))


def normalize_value(ioc_type: str, value: Any) -> tuple[str, str]:
    """Valida e normaliza; devolve ``(tipo_canônico, valor_normalizado)``.

    Tipo genérico (``ip``/``hash``/``cidr``/ausente) é inferido do valor.
    Levanta :class:`CtiError` para qualquer coisa inválida.
    """
    if value is None:
        raise CtiError("valor de IOC ausente")
    text = refang(str(value))
    if not text or len(text) > MAX_VALUE_LEN:
        raise CtiError("valor de IOC vazio ou longo demais")
    kind = str(ioc_type or "").strip().lower()
    kind = _TYPE_ALIASES.get(kind, kind) or ""
    if kind and kind not in IOC_TYPES:
        raise CtiError(f"tipo de IOC não suportado: {ioc_type!r}")
    try:
        if kind in ("ipv4", "ipv6", ""):
            try:
                ip = ipaddress.ip_address(text)
            except ValueError:
                if kind:
                    raise CtiError(f"IP inválido: {value!r}")
            else:
                if ip.is_unspecified or ip.is_multicast:
                    raise CtiError(f"IP não utilizável como IOC: {value!r}")
                want = "ipv4" if ip.version == 4 else "ipv6"
                if kind and kind != want:
                    raise CtiError(f"tipo {kind} ≠ valor {want}: {value!r}")
                return want, str(ip)
        if kind in ("ipv4-cidr", "ipv6-cidr", "") and "/" in text:
            net = ipaddress.ip_network(text, strict=False)
            if net.prefixlen == 0:
                raise CtiError("CIDR /0 recusado (casaria com tudo)")
            want = "ipv4-cidr" if net.version == 4 else "ipv6-cidr"
            if kind and kind != want:
                raise CtiError(f"tipo {kind} ≠ valor {want}: {value!r}")
            return want, str(net)
        if kind in ("ipv4-cidr", "ipv6-cidr"):
            raise CtiError(f"CIDR inválido: {value!r}")
        if kind == "domain":
            return "domain", _norm_domain(text)
        if kind == "url":
            return "url", _norm_url(text)
        if kind == "email":
            local, sep, domain = text.lower().partition("@")
            if not sep or not local or len(local) > 64 or " " in text:
                raise CtiError(f"e-mail inválido: {value!r}")
            return "email", f"{local}@{_norm_domain(domain)}"
        if kind in _HASH_LEN or kind == "":
            low = text.lower()
            if re.fullmatch(r"[0-9a-f]+", low):
                for name, size in _HASH_LEN.items():
                    if len(low) == size and kind in ("", name):
                        return name, low
                if kind:
                    raise CtiError(f"hash {kind} com tamanho errado: {value!r}")
            elif kind:
                raise CtiError(f"hash {kind} não-hex: {value!r}")
        if kind == "":  # inferência final: URL, e-mail ou domínio
            if "://" in text:
                return "url", _norm_url(text)
            if "@" in text:
                return normalize_value("email", text)
            return "domain", _norm_domain(text)
    except CtiError:
        raise
    except (ValueError, UnicodeError) as exc:
        raise CtiError(f"IOC inválido ({ioc_type!r}): {value!r}") from exc
    raise CtiError(f"IOC inválido ({ioc_type!r}): {value!r}")


def parse_confidence(value: Any, default: float = 50.0) -> float:
    """0–100. ``<=1`` = fração; string com ``%`` aceita. Fora disso, erro."""
    if value is None or value == "":
        return float(default)
    if isinstance(value, bool):
        raise CtiError(f"confiança inválida: {value!r}")
    if isinstance(value, str):
        value = value.strip().rstrip("%")
    try:
        num = float(value)
    except (TypeError, ValueError) as exc:
        raise CtiError(f"confiança inválida: {value!r}") from exc
    if math.isnan(num) or math.isinf(num) or num < 0 or num > 100:
        raise CtiError(f"confiança fora de 0–100: {value!r}")
    return round(num * 100 if num <= 1 else num, 2)


def _parse_dt(value: Any) -> datetime | None:
    """Converte data (datetime, epoch, ISO ou AAAA-MM-DD[ HH:MM:SS]) em datetime UTC; vazio vira None."""
    if value in (None, ""):
        return None
    if isinstance(value, datetime):
        return _aware(value)
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return parse_timestamp(value)
    text = str(value).strip()
    try:
        return _aware(datetime.fromisoformat(text.replace("Z", "+00:00")))
    except ValueError:
        pass
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
        try:
            return datetime.strptime(text, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    raise CtiError(f"data inválida: {value!r}")


def _clean_tags(raw: Any) -> list[str]:
    """Normaliza tags (minúsculas, sem duplicar, com tetos de quantidade e tamanho)."""
    if raw in (None, ""):
        return []
    items = re.split(r"[;|,]", raw) if isinstance(raw, str) else list(raw)
    tags: list[str] = []
    for item in items:
        tag = str(item).strip().lower()[:MAX_TAG_LEN]
        if tag and tag not in tags:
            tags.append(tag)
        if len(tags) >= MAX_TAGS:
            break
    return tags


# ---------------------------------------------------------------- indicador
@dataclass
class Indicator:
    """IOC normalizado com confiança por fonte, validade, tags e estado de revogação."""
    type: str
    value: str
    confidence_by_source: dict[str, float] = field(default_factory=dict)
    first_seen: datetime = field(default_factory=_now)
    last_seen: datetime = field(default_factory=_now)
    valid_from: datetime | None = None
    valid_until: datetime | None = None   # None → TTL padrão do tipo
    tags: list[str] = field(default_factory=list)
    revoked: bool = False
    external_ids: list[str] = field(default_factory=list)

    @property
    def key(self) -> tuple[str, str]:
        """Chave de deduplicação (tipo, valor normalizado)."""
        return (self.type, self.value)

    @property
    def sources(self) -> list[str]:
        """Fontes que reportaram o IOC, ordenadas."""
        return sorted(self.confidence_by_source)

    @property
    def confidence(self) -> float:
        """Fusão OU-probabilístico das fontes (sem decaimento)."""
        if not self.confidence_by_source:
            return 50.0
        miss = 1.0
        for conf in self.confidence_by_source.values():
            miss *= 1.0 - conf / 100.0
        return round(100.0 * (1.0 - miss), 2)

    @property
    def expires_at(self) -> datetime:
        """Expiração explícita ou last_seen + TTL padrão do tipo."""
        if self.valid_until:
            return self.valid_until
        return self.last_seen + timedelta(days=DEFAULT_TTL_DAYS[self.type])

    def is_active(self, at: datetime | None = None) -> bool:
        """True se não revogado e dentro da janela de validade no instante dado."""
        at = _aware(at) or _now()
        if self.revoked:
            return False
        if self.valid_from and at < self.valid_from:
            return False
        return at < self.expires_at

    def effective_confidence(self, at: datetime | None = None) -> float:
        """Confiança com decaimento (meia-vida por tipo desde last_seen)."""
        at = _aware(at) or _now()
        age_days = max(0.0, (at - self.last_seen).total_seconds() / 86_400)
        factor = 0.5 ** (age_days / HALF_LIFE_DAYS[self.type])
        return round(self.confidence * factor, 2)

    def merge(self, other: "Indicator") -> None:
        """Funde duplicata: fonte nova soma, mesma fonte fica o maior."""
        for src, conf in other.confidence_by_source.items():
            self.confidence_by_source[src] = max(
                conf, self.confidence_by_source.get(src, 0.0))
        self.first_seen = min(self.first_seen, other.first_seen)
        self.last_seen = max(self.last_seen, other.last_seen)
        starts = [d for d in (self.valid_from, other.valid_from) if d]
        self.valid_from = min(starts) if starts else None
        ends = [d for d in (self.valid_until, other.valid_until) if d]
        self.valid_until = max(ends) if ends else None
        # revogação é pegajosa: só sai com remoção explícita do operador
        self.revoked = self.revoked or other.revoked
        for tag in other.tags:
            if tag not in self.tags and len(self.tags) < MAX_TAGS:
                self.tags.append(tag)
        for ext in other.external_ids:
            if ext not in self.external_ids and len(self.external_ids) < MAX_TAGS:
                self.external_ids.append(ext)

    def to_dict(self) -> dict[str, Any]:
        """Serializa o indicador (confiança fundida, fontes, datas ISO, tags) para JSON."""
        return {
            "type": self.type, "value": self.value,
            "confidence": self.confidence,
            "confidence_by_source": dict(sorted(self.confidence_by_source.items())),
            "sources": self.sources,
            "first_seen": self.first_seen.isoformat(),
            "last_seen": self.last_seen.isoformat(),
            "valid_from": self.valid_from.isoformat() if self.valid_from else None,
            "valid_until": self.valid_until.isoformat() if self.valid_until else None,
            "expires_at": self.expires_at.isoformat(),
            "revoked": self.revoked, "tags": list(self.tags),
            "external_ids": list(self.external_ids),
        }


def _indicator_from_fields(fields: dict[str, Any], *, default_source: str,
                           now: datetime) -> Indicator:
    """Constrói Indicator a partir de registro genérico, validando tipo/valor, confiança, datas, TTL e revogação."""
    raw_type = fields.get("type") or fields.get("ioc_type") or fields.get("kind") or ""
    raw_value = next((fields[k] for k in
                      ("value", "indicator", "ioc", "observable", "pattern_value")
                      if fields.get(k) not in (None, "")), None)
    ioc_type, value = normalize_value(str(raw_type), raw_value)
    source = str(fields.get("source") or fields.get("feed") or
                 fields.get("provider") or default_source).strip()[:MAX_SOURCE_LEN]
    if not source:
        source = default_source
    conf = parse_confidence(fields.get("confidence", fields.get("score")))
    first_raw = fields.get("first_seen") or fields.get("created")
    first = _parse_dt(first_raw) or now
    last = _parse_dt(fields.get("last_seen") or fields.get("modified") or
                     fields.get("updated"))
    if last is None:  # sem last_seen: vale a 1ª vez vista, ou agora se é novo
        last = first if first_raw else now
    valid_from = _parse_dt(fields.get("valid_from") or fields.get("valid_start"))
    valid_until = _parse_dt(fields.get("valid_until") or fields.get("expires_at") or
                            fields.get("expiry") or fields.get("expiration"))
    ttl = fields.get("ttl_days")
    if valid_until is None and ttl not in (None, ""):
        try:
            days = float(ttl)
        except (TypeError, ValueError) as exc:
            raise CtiError(f"ttl_days inválido: {ttl!r}") from exc
        if not (0 < days <= 3650):
            raise CtiError(f"ttl_days fora de 0–3650: {ttl!r}")
        valid_until = last + timedelta(days=days)
    if valid_from and valid_until and valid_until <= valid_from:
        raise CtiError("valid_until <= valid_from")
    revoked_raw = fields.get("revoked", False)
    revoked = revoked_raw is True or str(revoked_raw).lower() in ("true", "1", "yes", "sim")
    ext = fields.get("id") or fields.get("external_id")
    return Indicator(
        type=ioc_type, value=value, confidence_by_source={source: conf},
        first_seen=first, last_seen=max(last, first),
        valid_from=valid_from, valid_until=valid_until,
        tags=_clean_tags(fields.get("tags") or fields.get("labels")),
        revoked=revoked,
        external_ids=[str(ext)[:MAX_SOURCE_LEN]] if ext else [])


# ------------------------------------------------------------------- ingest
@dataclass
class IngestResult:
    """Contadores de uma ingestão CTI: aceitos, fundidos, rejeitados e erros guardados."""
    accepted: int = 0            # indicadores novos
    merged: int = 0              # duplicatas fundidas (dedupe)
    rejected: int = 0            # quarentena
    errors: list[dict[str, Any]] = field(default_factory=list)

    @property
    def total(self) -> int:
        """Total de itens processados (aceitos + fundidos + rejeitados)."""
        return self.accepted + self.merged + self.rejected

    def _reject(self, where: Any, reason: str) -> None:
        """Conta uma rejeição e guarda o erro (até o teto) com origem e motivo truncados."""
        self.rejected += 1
        if len(self.errors) < MAX_ERRORS_KEPT:
            self.errors.append({"where": str(where)[:80], "error": reason[:200]})

    def to_dict(self) -> dict[str, Any]:
        """Serializa contadores e erros da ingestão para JSON."""
        return {"accepted": self.accepted, "merged": self.merged,
                "rejected": self.rejected, "total": self.total,
                "errors": list(self.errors)}


# padrão STIX-like: [tipo:prop = 'valor'] / IN ('a','b') — regex fechada,
# sem eval; qualquer coisa fora disso é rejeitada como item inválido.
_STIX_PATTERN = re.compile(
    r"(ipv4-addr|ipv6-addr|domain-name|url|email-addr|file)"
    r":(value|hashes\.(?:'[^']+'|[A-Za-z0-9-]+))\s*(=|IN)\s*"
    r"(\([^)]*\)|'[^']*')", re.IGNORECASE)
_STIX_QUOTED = re.compile(r"'([^']*)'")


def _stix_items(obj: dict[str, Any]) -> list[dict[str, Any]]:
    """Um objeto STIX-like → 0..N registros genéricos de IOC."""
    obj_type = str(obj.get("type") or "").lower()
    base = {k: obj.get(k) for k in
            ("id", "confidence", "created", "modified", "valid_from",
             "valid_until", "revoked", "labels", "source")}
    if obj_type == "indicator":
        pattern = str(obj.get("pattern") or "")
        if len(pattern) > MAX_VALUE_LEN * 4:
            raise CtiError("pattern STIX longo demais")
        items = []
        for sco, prop, _op, rhs in _STIX_PATTERN.findall(pattern):
            values = _STIX_QUOTED.findall(rhs)
            for val in values:
                if sco.lower() == "file":
                    algo = prop.split(".", 1)[1].strip("'").upper()
                    kind = _STIX_HASH.get(algo)
                    if not kind:
                        continue
                    items.append({**base, "type": kind, "value": val})
                else:
                    items.append({**base, "type": _STIX_SCO[sco.lower()],
                                  "value": val})
        if not items:
            raise CtiError("indicator STIX sem pattern reconhecido")
        return items
    if obj_type in _STIX_SCO:
        return [{**base, "type": _STIX_SCO[obj_type], "value": obj.get("value")}]
    if obj_type == "file" and isinstance(obj.get("hashes"), dict):
        items = [{**base, "type": _STIX_HASH[str(algo).upper()], "value": val}
                 for algo, val in obj["hashes"].items()
                 if str(algo).upper() in _STIX_HASH]
        if items:
            return items
        raise CtiError("file STIX sem hash suportado")
    if obj_type in _STIX_CONTEXT:
        return []  # malware/report/relationship etc.: contexto, não é IOC
    return [obj]  # registro genérico {type: ipv4, value: ...} passa direto


def _records_from_json(data: Any) -> list[Any]:
    """Extrai a lista de registros de um JSON (lista ou dict com chave conhecida); senão levanta CtiError."""
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        for key in ("objects", "indicators", "iocs", "data", "items", "results"):
            if isinstance(data.get(key), list):
                return data[key]
        return [data]
    raise CtiError("JSON de IOC deve ser objeto ou lista")


class IndicatorStore:
    """Coleção em memória indexada por (tipo, valor). Sem persistência
    nem rede neste MVP — exporte/importe JSON para guardar em arquivo."""

    def __init__(self, *, min_confidence: float = 50.0) -> None:
        """Cria a coleção vazia com o limiar de confiança efetiva para match (0–100)."""
        if not (0 <= min_confidence <= 100):
            raise CtiError("min_confidence fora de 0–100")
        self.min_confidence = float(min_confidence)
        self._by_key: dict[tuple[str, str], Indicator] = {}
        self._allowlist: set[tuple[str, str]] = set()

    def __len__(self) -> int:
        """Quantidade de indicadores armazenados."""
        return len(self._by_key)

    def __contains__(self, key: tuple[str, str]) -> bool:
        """True se a chave (tipo, valor) existe na coleção."""
        return key in self._by_key

    def get(self, ioc_type: str, value: Any) -> Indicator | None:
        """Busca indicador por tipo/valor normalizados; inválido ou ausente devolve None."""
        try:
            return self._by_key.get(normalize_value(ioc_type, value))
        except CtiError:
            return None

    def all(self) -> list[Indicator]:
        """Todos os indicadores, ordenados por (tipo, valor)."""
        return [self._by_key[k] for k in sorted(self._by_key)]

    # ------------------------------------------------------------ escrita
    def add(self, indicator: Indicator) -> bool:
        """True se novo; False se duplicata fundida (dedupe)."""
        existing = self._by_key.get(indicator.key)
        if existing is None:
            self._by_key[indicator.key] = indicator
            return True
        existing.merge(indicator)
        return False

    def add_record(self, record: dict[str, Any], *, source: str = "manual",
                   now: datetime | None = None) -> bool:
        """Valida um registro genérico e o adiciona/funde; True se era novo."""
        return self.add(_indicator_from_fields(
            record, default_source=source, now=_aware(now) or _now()))

    def remove(self, ioc_type: str, value: Any) -> bool:
        """Remove o indicador da chave; True se existia."""
        return self._by_key.pop(normalize_value(ioc_type, value), None) is not None

    def revoke(self, ioc_type: str, value: Any) -> bool:
        """Marca o indicador como revogado (para de casar); True se existia."""
        ind = self.get(ioc_type, value)
        if ind is None:
            return False
        ind.revoked = True
        return True

    def add_allowlist(self, ioc_type: str, value: Any) -> None:
        """Conhecido-bom: nunca casa, mesmo se um feed o listar."""
        self._allowlist.add(normalize_value(ioc_type, value))

    def purge_expired(self, at: datetime | None = None) -> int:
        """Remove indicadores expirados no instante dado e devolve quantos saíram."""
        at = _aware(at) or _now()
        dead = [k for k, ind in self._by_key.items() if at >= ind.expires_at]
        for key in dead:
            del self._by_key[key]
        return len(dead)

    def active(self, at: datetime | None = None) -> list[Indicator]:
        """Indicadores ativos, acima do limiar de confiança e fora da allowlist."""
        at = _aware(at) or _now()
        return [ind for ind in self.all()
                if ind.is_active(at)
                and ind.effective_confidence(at) >= self.min_confidence
                and ind.key not in self._allowlist]

    # ------------------------------------------------------------- ingest
    def _ingest_records(self, records: Iterable[Any], *, source: str,
                        now: datetime, strict: bool,
                        expand_stix: bool) -> IngestResult:
        """Ingere registros um a um (expandindo STIX se pedido), fundindo duplicatas e quarentenando inválidos."""
        result = IngestResult()
        for idx, record in enumerate(records):
            if idx >= MAX_INDICATORS:
                result._reject(idx, f"limite de {MAX_INDICATORS} indicadores")
                break
            try:
                if not isinstance(record, dict):
                    raise CtiError(f"registro não é objeto: {type(record).__name__}")
                items = _stix_items(record) if expand_stix else [record]
                if expand_stix and not items:
                    continue  # objeto de contexto STIX: ignora sem erro
                for item in items:
                    ind = _indicator_from_fields(item, default_source=source, now=now)
                    if self.add(ind):
                        result.accepted += 1
                    else:
                        result.merged += 1
            except CtiError as exc:
                if strict:
                    raise
                result._reject(idx, str(exc))
        return result

    @staticmethod
    def _check_size(text: str) -> None:
        """Recusa entrada acima do teto de bytes anti-DoS, levantando CtiError."""
        if len(text.encode("utf-8", "ignore")) > MAX_INPUT_BYTES:
            raise CtiError(f"entrada maior que {MAX_INPUT_BYTES} bytes")

    def ingest_json(self, data: Any, *, source: str = "json",
                    now: datetime | None = None, strict: bool = False) -> IngestResult:
        """Dict/list já parseado, ou texto JSON / JSONL."""
        now = _aware(now) or _now()
        if isinstance(data, (str, bytes)):
            text = data.decode("utf-8") if isinstance(data, bytes) else data
            self._check_size(text)
            try:
                parsed = json.loads(text)
            except json.JSONDecodeError:
                records, bad = [], []
                for lineno, line in enumerate(text.splitlines(), 1):
                    if not line.strip():
                        continue
                    try:
                        records.append(json.loads(line))
                    except json.JSONDecodeError as exc:
                        bad.append((lineno, str(exc)))
                result = self._ingest_records(records, source=source, now=now,
                                              strict=strict, expand_stix=True)
                for lineno, err in bad:
                    if strict:
                        raise CtiError(f"linha {lineno}: {err}")
                    result._reject(f"linha {lineno}", err)
                return result
            data = parsed
        return self._ingest_records(_records_from_json(data), source=source,
                                    now=now, strict=strict, expand_stix=True)

    def ingest_csv(self, text: str, *, source: str = "csv",
                   now: datetime | None = None, strict: bool = False) -> IngestResult:
        """CSV com cabeçalho; colunas type/value (ou indicator/ioc) etc.

        Delimitador detectado entre ``,`` ``;`` e tab pela 1ª linha.
        """
        now = _aware(now) or _now()
        self._check_size(text)
        first = text.splitlines()[0] if text.splitlines() else ""
        delimiter = max((",", ";", "\t"), key=first.count)
        reader = csv.DictReader(io.StringIO(text), delimiter=delimiter)
        if not reader.fieldnames:
            raise CtiError("CSV sem cabeçalho")
        records = []
        for row in reader:
            records.append({str(k).strip().lower(): (v.strip() if isinstance(v, str) else v)
                            for k, v in row.items() if k})
        return self._ingest_records(records, source=source, now=now,
                                    strict=strict, expand_stix=False)

    def ingest_stix(self, data: Any, *, source: str = "stix",
                    now: datetime | None = None, strict: bool = False) -> IngestResult:
        """Bundle STIX-like (dict ou texto JSON). Objetos que não são
        indicator/SCO (malware, report, relationship…) são ignorados."""
        if isinstance(data, (str, bytes)):
            text = data.decode("utf-8") if isinstance(data, bytes) else data
            self._check_size(text)
            try:
                data = json.loads(text)
            except json.JSONDecodeError as exc:
                raise CtiError(f"STIX não é JSON válido: {exc}") from exc
        return self._ingest_records(_records_from_json(data), source=source,
                                    now=_aware(now) or _now(), strict=strict,
                                    expand_stix=True)

    def load_file(self, path: str | Path, *, source: str | None = None,
                  now: datetime | None = None, strict: bool = False) -> IngestResult:
        """Arquivo local .json/.jsonl/.csv (formato pelo sufixo/conteúdo).

        Recusa URL de propósito: este módulo não faz rede.
        """
        text_path = str(path)
        if re.match(r"(?i)^https?://", text_path):
            raise CtiError("CTI offline: load_file não busca URL (sem rede)")
        file_path = Path(path)
        if file_path.stat().st_size > MAX_INPUT_BYTES:
            raise CtiError(f"arquivo maior que {MAX_INPUT_BYTES} bytes")
        text = file_path.read_text(encoding="utf-8")
        src = source or file_path.name
        suffix = file_path.suffix.lower()
        if suffix == ".csv":
            return self.ingest_csv(text, source=src, now=now, strict=strict)
        if suffix in (".json", ".jsonl", ".stix"):
            return self.ingest_json(text, source=src, now=now, strict=strict)
        stripped = text.lstrip()
        if stripped.startswith(("{", "[")):
            return self.ingest_json(text, source=src, now=now, strict=strict)
        return self.ingest_csv(text, source=src, now=now, strict=strict)

    def export_json(self) -> str:
        """Exporta todos os indicadores como texto JSON indentado."""
        return json.dumps([ind.to_dict() for ind in self.all()],
                          ensure_ascii=False, indent=2)

    # --------------------------------------------------------------- match
    def _usable(self, ind: Indicator | None, at: datetime) -> Indicator | None:
        """Devolve o indicador só se ativo, fora da allowlist e acima do limiar; senão None."""
        if ind is None or ind.key in self._allowlist or not ind.is_active(at):
            return None
        if ind.effective_confidence(at) < self.min_confidence:
            return None
        return ind

    def lookup(self, ioc_type: str, value: Any, *,
               at: datetime | None = None) -> Indicator | None:
        """Match exato de um valor já tipado (respeita expiração/allowlist)."""
        at = _aware(at) or _now()
        try:
            key = normalize_value(ioc_type, value)
        except CtiError:
            return None
        if key in self._allowlist:
            return None
        return self._usable(self._by_key.get(key), at)

    def _match_domain(self, domain: str, at: datetime) -> tuple[Indicator, str] | None:
        """Exato, curinga ``*.dominio`` ou pai listado (subdomínio casa)."""
        try:
            normalized = _norm_domain(domain)
        except CtiError:
            return None
        if ("domain", normalized) in self._allowlist:
            return None
        labels = normalized.split(".")
        for i in range(len(labels) - 1):  # host, pai, avô… (nunca só o TLD)
            candidate = ".".join(labels[i:])
            if ("domain", candidate) in self._allowlist:
                return None  # allowlist de pai protege os subdomínios
            for key, kind in ((("domain", candidate), "exact" if i == 0 else "domain_suffix"),
                              (("domain", "*." + candidate), "wildcard")):
                ind = self._usable(self._by_key.get(key), at)
                if ind:
                    return ind, kind
        return None

    def _match_ip(self, value: Any, at: datetime) -> tuple[Indicator, str] | None:
        """Casa IP exato ou contido em IOC CIDR utilizável, respeitando a allowlist."""
        try:
            ip = ipaddress.ip_address(str(value).strip())
        except ValueError:
            return None
        kind = "ipv4" if ip.version == 4 else "ipv6"
        ind = self.lookup(kind, str(ip), at=at)
        if ind:
            return ind, "exact"
        if (kind, str(ip)) in self._allowlist:
            return None
        # sem índice de prefixos no MVP: varredura linear só dos IOCs CIDR
        for (k, v), candidate in self._by_key.items():
            if k == f"{kind}-cidr" and ip in ipaddress.ip_network(v):
                usable = self._usable(candidate, at)
                if usable:
                    return usable, "cidr"
        return None

    def match_event(self, event: Event | dict[str, Any], *,
                    at: datetime | None = None,
                    scan_text: bool = True) -> list["IndicatorMatch"]:
        """Casa IOCs ativos contra campos do evento (dict aninhado ou plano,
        ou :class:`~siem_soar.models.Event`). Sem duplicar o mesmo IOC."""
        fields: dict[str, Any] = event.fields if isinstance(event, Event) \
            else flatten(event)
        at = _aware(at) or (event.timestamp if isinstance(event, Event) else _now())
        matches: dict[tuple[str, str], IndicatorMatch] = {}

        def record(found: tuple[Indicator, str] | None, field_name: str,
                   matched: Any) -> None:
            """Registra o primeiro match de cada IOC (sem duplicar) com campo, valor e tipo de casamento."""
            if not found:
                return
            ind, kind = found
            if ind.key not in matches:  # 1º campo vence; sem tempestade
                matches[ind.key] = IndicatorMatch(
                    indicator=ind, field=field_name,
                    matched_value=str(matched)[:MAX_VALUE_LEN], match_kind=kind,
                    effective_confidence=ind.effective_confidence(at))

        def values(names: Iterable[str]) -> Iterable[tuple[str, Any]]:
            """Gera (campo, valor) dos nomes pedidos presentes no evento, desembrulhando listas."""
            for name in names:
                raw = fields.get(name)
                if raw in (None, ""):
                    continue
                for item in (raw if isinstance(raw, (list, tuple)) else [raw]):
                    if item not in (None, ""):
                        yield name, item

        for name, val in values(("source.ip", "src_ip", "destination.ip",
                                 "dst_ip", "client.ip", "server.ip",
                                 "host.ip", "remote_ip")):
            record(self._match_ip(val, at), name, val)
        for name, val in values(("dns.question.name", "url.domain",
                                 "destination.domain", "domain", "dns.query")):
            record(self._match_domain(str(val), at), name, val)
        for name, val in values(("url.full", "url.original", "url", "http.url")):
            try:
                normalized = _norm_url(str(val))
            except CtiError:
                continue
            ind = self.lookup("url", normalized, at=at)
            record((ind, "exact") if ind else None, name, val)
            host = urlsplit(normalized).hostname or ""
            try:
                ipaddress.ip_address(host)
            except ValueError:
                record(self._match_domain(host, at), name, val)
            else:
                record(self._match_ip(host, at), name, val)
        for algo in _HASH_LEN:
            for name, val in values((f"file.hash.{algo}", f"process.hash.{algo}",
                                     f"hash.{algo}", algo)):
                ind = self.lookup(algo, val, at=at)
                record((ind, "exact") if ind else None, name, val)
        for name, val in values(("user.email", "email", "sender.email",
                                 "source.user.email")):
            ind = self.lookup("email", val, at=at)
            record((ind, "exact") if ind else None, name, val)
        if scan_text:
            for name, val in values(("message", "process.command_line",
                                     "command_line", "msg")):
                for kind, candidate in _extract_from_text(str(val)[:MAX_TEXT_SCAN]):
                    if kind in ("ipv4", "ipv6"):
                        record(self._match_ip(candidate, at), name, candidate)
                    elif kind == "url":
                        ind = self.lookup("url", candidate, at=at)
                        record((ind, "text") if ind else None, name, candidate)
                    else:
                        ind = self.lookup(kind, candidate, at=at)
                        record((ind, "text") if ind else None, name, candidate)
        return sorted(matches.values(),
                      key=lambda m: -m.effective_confidence)

    def enrich_event(self, event: Event, *, at: datetime | None = None) -> list["IndicatorMatch"]:
        """Anota o evento com ``threat.*`` e devolve os matches."""
        matches = self.match_event(event, at=at)
        if matches:
            event.fields["threat.matches"] = len(matches)
            event.fields["threat.indicator.type"] = [m.indicator.type for m in matches]
            event.fields["threat.indicator.value"] = [m.indicator.value for m in matches]
            event.fields["threat.indicator.confidence"] = \
                [m.effective_confidence for m in matches]
        return matches


_TEXT_URL = re.compile(r"https?://[^\s'\"<>)\]]+", re.IGNORECASE)
_TEXT_IP = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_TEXT_HASH = re.compile(r"\b[0-9a-fA-F]{32}\b|\b[0-9a-fA-F]{40}\b|"
                        r"\b[0-9a-fA-F]{64}\b|\b[0-9a-fA-F]{128}\b")


def _extract_from_text(text: str) -> list[tuple[str, str]]:
    """Extrai candidatos (URL/IP/hash) de texto livre; validação depois.

    Domínio solto em texto NÃO é extraído: falso positivo demais
    (nome de arquivo, versão) — domínio casa por campo estruturado.
    """
    found: list[tuple[str, str]] = []
    seen: set[str] = set()
    for regex in (_TEXT_URL, _TEXT_IP, _TEXT_HASH):
        for hit in regex.findall(text):
            hit = hit.rstrip(".,;:")
            if hit in seen:
                continue
            seen.add(hit)
            try:
                found.append(normalize_value("", hit))
            except CtiError:
                continue
            if len(found) >= 64:
                return found
    return found


@dataclass
class IndicatorMatch:
    """Casamento de um IOC com um campo do evento, com confiança efetiva no instante do match."""
    indicator: Indicator
    field: str
    matched_value: str
    match_kind: str            # exact | domain_suffix | wildcard | cidr | text
    effective_confidence: float

    @property
    def severity(self) -> str:
        """Severidade derivada da confiança efetiva (critical/high/medium/low)."""
        conf = self.effective_confidence
        return "critical" if conf >= 90 else "high" if conf >= 75 else \
            "medium" if conf >= 50 else "low"

    def to_dict(self) -> dict[str, Any]:
        """Serializa o match (IOC, campo, tipo, severidade, confiança, fontes, expiração)."""
        return {
            "type": self.indicator.type, "value": self.indicator.value,
            "field": self.field, "matched_value": self.matched_value,
            "match_kind": self.match_kind, "severity": self.severity,
            "confidence": self.indicator.confidence,
            "effective_confidence": self.effective_confidence,
            "sources": self.indicator.sources,
            "tags": list(self.indicator.tags),
            "expires_at": self.indicator.expires_at.isoformat(),
        }

    def alert_for(self, event: Event) -> Alert:
        """Cria o Alert kind=cti do match para o evento, com contexto e descrição do casamento."""
        ind = self.indicator
        return Alert(
            rule_id="CTI-001",
            title=f"IOC conhecido no evento: {ind.type} {ind.value}",
            severity=self.severity, event_ids=[event.id],
            group_key={"threat.indicator.type": ind.type,
                       "threat.indicator.value": ind.value},
            tags=["cti", "ioc", *ind.tags],
            description=(f"Campo {self.field} casou ({self.match_kind}) com IOC "
                         f"de {', '.join(ind.sources)}; confiança efetiva "
                         f"{self.effective_confidence:.0f}/100."),
            context={"source.ip": event.get("source.ip"),
                     "user.name": event.get("user.name"),
                     "host.name": event.get("host.name"),
                     "cti": self.to_dict()},
            kind="cti")
