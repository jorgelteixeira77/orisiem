#!/usr/bin/env python3
"""Benchmark sintético — correlação, CTI match e scoring de vulnerabilidades.

ORI SIEM (produto SIEM+SOAR open-source). Somente dados sintéticos
determinísticos (seed fixa, IPs de documentação RFC 5737 / privados
gerados, domínios ``.invalid``, hashes de contadores, CVE-2099-*):
nenhuma rede, nenhum dado real, nenhuma escrita fora de stdout/--json.

Mede, por cenário: vazão (ops/s ou eps), latência média e p50/p95/p99
(quando coletada por chamada), alertas/matches gerados e memória
(tracemalloc). Inclui checagens de qualidade (respostas conhecidas)
para o número de performance nunca vir desacompanhado de correção.

Uso:
    python3 scripts/bench_correlation_quality.py            # completo
    python3 scripts/bench_correlation_quality.py --quick    # reduzido
    python3 scripts/bench_correlation_quality.py --json out.json
    python3 scripts/bench_correlation_quality.py --no-profile

Notas de método:
- Eventos/registros de entrada são pré-construídos (custo de construção
  é medido à parte onde relevante); o relógio cobre só a operação.
- Cenários pequenos rodam 3x e reportam a mediana; cenários de escala
  rodam 1x (o custo já é o sinal). GC fica ligado, como em produção.
- CPU compartilhada => valores absolutos variam; razões de escala
  (2x entrada -> ?x tempo) são o resultado robusto.
"""
from __future__ import annotations

import argparse
import cProfile
import gc
import hashlib
import io
import json
import pstats
import random
import statistics
import sys
import time
import tracemalloc
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from siem_soar.correlation import Correlator, parse_timespan  # noqa: E402
from siem_soar.cti import IndicatorStore  # noqa: E402
from siem_soar.engine import Engine  # noqa: E402
from siem_soar.models import Event  # noqa: E402
from siem_soar.rules import Rule  # noqa: E402
from ori_vuln_feeds.cvss import cvss_v3_base_score  # noqa: E402
from ori_vuln_feeds.models import VulnerabilityRecord  # noqa: E402
from ori_vuln_feeds.scoring import ExposureContext, rank_records, score_risk  # noqa: E402

BASE = datetime(2026, 12, 25, tzinfo=timezone.utc)
SEED = 42
RESULTS: list[dict] = []
QUICK = False


# ------------------------------------------------------------------ helpers
def pct(sorted_ns: list[int], q: float) -> float:
    if not sorted_ns:
        return 0.0
    idx = min(len(sorted_ns) - 1, int(q * len(sorted_ns)))
    return sorted_ns[idx] / 1000.0  # µs


def record(section: str, scenario: str, ops: int, seconds: float,
           lat_ns: list[int] | None = None, extra: str = "") -> dict:
    row = {"section": section, "scenario": scenario, "ops": ops,
           "seconds": round(seconds, 4),
           "ops_per_s": round(ops / seconds) if seconds else None,
           "us_per_op": round(seconds / ops * 1e6, 2) if ops else None,
           "extra": extra}
    if lat_ns:
        s = sorted(lat_ns)
        row.update({"p50_us": round(pct(s, 0.50), 2),
                    "p95_us": round(pct(s, 0.95), 2),
                    "p99_us": round(pct(s, 0.99), 2),
                    "max_us": round(s[-1] / 1000.0, 2)})
    RESULTS.append(row)
    return row


def timed(section: str, scenario: str, ops: int, fn, repeats: int = 1,
          extra_fn=None) -> dict:
    """Roda fn() `repeats`x (fn reconstrói o estado), mediana do tempo."""
    if QUICK:
        repeats = min(repeats, 2)
    times, extra = [], ""
    for _ in range(repeats):
        gc.collect()
        t0 = time.perf_counter()
        out = fn()
        times.append(time.perf_counter() - t0)
        if extra_fn:
            extra = extra_fn(out)
    return record(section, scenario, ops, statistics.median(times), extra=extra)


def timed_lat(section: str, scenario: str, items, fn, extra_fn=None) -> dict:
    """Latência por chamada (perf_counter_ns em volta de cada fn(item))."""
    lat, t0 = [], time.perf_counter()
    for item in items:
        a = time.perf_counter_ns()
        fn(item)
        lat.append(time.perf_counter_ns() - a)
    return record(section, scenario, len(items), time.perf_counter() - t0,
                  lat_ns=lat, extra=extra_fn() if extra_fn else "")


def table(rows: list[dict]) -> str:
    head = "| Cenário | Ops | Tempo (s) | Ops/s | µs/op | p50 µs | p95 µs | p99 µs | Extra |"
    sep = "|---|---:|---:|---:|---:|---:|---:|---:|---|"
    lines = [head, sep]
    for r in rows:
        lines.append(
            f"| {r['scenario']} | {r['ops']:,} | {r['seconds']:.3f} | "
            f"{r['ops_per_s']:,} | {r['us_per_op']:,.2f} | "
            f"{r.get('p50_us', '—')} | {r.get('p95_us', '—')} | "
            f"{r.get('p99_us', '—')} | {r['extra']} |")
    return "\n".join(lines)


def section(title: str) -> int:
    print(f"\n## {title}\n")
    return len(RESULTS)


def flush(start: int) -> None:
    print(table(RESULTS[start:]))


def corr_rule(rid="c1", typ="event_count", rules=("r1",), thr=5, span="5m",
              group=("user.name", "source.ip"), field=None) -> Rule:
    corr = {"type": typ, "rules": list(rules), "group_by": list(group),
            "timespan": span, "threshold": {"gte": thr}}
    if field:
        corr["field"] = field
    return Rule.from_dict({"id": rid, "title": rid, "level": "high",
                           "correlation": corr})


def ev(i: int, ts_offset_s: float = 0.0, **fields) -> Event:
    return Event(fields=fields, timestamp=BASE + timedelta(seconds=ts_offset_s),
                 id=str(i))


# ------------------------------------------------------------- qualidade
def quality_checks() -> None:
    start = section("0. Qualidade (respostas conhecidas, dados sintéticos)")
    checks: list[tuple[str, bool]] = []

    def chk(name, cond):
        checks.append((name, bool(cond)))

    # event_count: 4 falhas = silêncio, 5ª alerta, cooldown suprime
    co = Correlator([corr_rule(thr=5)])
    alerts = []
    for i in range(10):
        alerts += co.feed("r1", ev(i, i, **{"user.name": "u", "source.ip": "192.0.2.1"}))
    chk("event_count gte=5: 10 hits/10s -> exatamente 1 alerta (cooldown)", len(alerts) == 1)
    chk("event_count: alerta carrega 5 event_ids", alerts and len(alerts[0].event_ids) == 5)

    # value_count: portas distintas (port scan), repetida não conta 2x
    co = Correlator([corr_rule(typ="value_count", thr=4, field="destination.port")])
    alerts = []
    for i, port in enumerate([22, 22, 80, 443, 3389]):
        alerts += co.feed("r1", ev(i, i, **{"user.name": "u", "source.ip": "192.0.2.1",
                                            "destination.port": port}))
    chk("value_count: 4 portas distintas (1 repetida) -> 1 alerta", len(alerts) == 1)
    chk("value_count: distinct_values no contexto",
        alerts and alerts[0].context.get("distinct_values") == ["22", "3389", "443", "80"])

    # temporal_ordered: ordem importa
    co = Correlator([corr_rule(typ="temporal_ordered", rules=("a", "b", "c"), thr=0)])
    rev = []
    for i, r in enumerate(["c", "b", "a"]):
        rev += co.feed(r, ev(i, i, **{"user.name": "u", "source.ip": "192.0.2.1"}))
    chk("temporal_ordered: c,b,a não alerta", len(rev) == 0)
    co = Correlator([corr_rule(typ="temporal_ordered", rules=("a", "b", "c"), thr=0)])
    fwd = []
    for i, r in enumerate(["a", "x", "b", "c"]):
        fwd += co.feed(r, ev(i, i, **{"user.name": "u", "source.ip": "192.0.2.1"}))
    chk("temporal_ordered: a,x,b,c alerta (subsequência)", len(fwd) == 1)

    # janela: hits fora do timespan não somam
    co = Correlator([corr_rule(thr=3, span="5m")])
    alerts = []
    for i, t in enumerate([0, 60, 400, 460]):  # 3º/4º fora da janela dos 1ºs
        alerts += co.feed("r1", ev(i, t, **{"user.name": "u", "source.ip": "192.0.2.1"}))
    chk("janela 5m: hits espaçados não disparam", len(alerts) == 0)

    # CTI: kinds de match + proteções
    s = IndicatorStore()
    for typ, val in [("ipv4", "192.0.2.66"), ("ipv4-cidr", "198.51.100.0/24"),
                     ("domain", "evil.example.invalid"),
                     ("domain", "*.wild.example.invalid"),
                     ("url", "https://bad.example.invalid/x"),
                     ("sha256", hashlib.sha256(b"synthetic").hexdigest())]:
        s.add_record({"type": typ, "value": val, "confidence": 95, "source": "bench"},
                     now=BASE)
    s.add_record({"type": "ipv4", "value": "192.0.2.99", "confidence": 95,
                  "source": "bench"}, now=BASE)
    s.add_allowlist("ipv4", "192.0.2.99")
    s.add_record({"type": "domain", "value": "low.example.invalid",
                  "confidence": 10, "source": "bench"}, now=BASE)
    e = ev(0, 0, **{"source.ip": "192.0.2.66", "destination.ip": "198.51.100.7",
                    "dns.question.name": "sub.evil.example.invalid",
                    "url.full": "https://bad.example.invalid/x",
                    "message": f"hash {hashlib.sha256(b'synthetic').hexdigest()} visto"})
    kinds = {m.indicator.type: m.match_kind for m in s.match_event(e, at=BASE)}
    chk("CTI exact ipv4", kinds.get("ipv4") == "exact")
    chk("CTI cidr", kinds.get("ipv4-cidr") == "cidr")
    chk("CTI domain_suffix", "domain_suffix" in kinds.values())
    chk("CTI url exact", kinds.get("url") == "exact")
    chk("CTI hash via texto livre", kinds.get("sha256") == "text")
    wild = s.match_event(ev(1, 0, **{"dns.question.name": "a.wild.example.invalid"}), at=BASE)
    chk("CTI wildcard *.dominio", wild and wild[0].match_kind == "wildcard")
    chk("CTI allowlist vence IOC",
        s.match_event(ev(2, 0, **{"source.ip": "192.0.2.99"}), at=BASE) == [])
    chk("CTI confiança baixa não casa",
        s.match_event(ev(3, 0, **{"dns.question.name": "low.example.invalid"}), at=BASE) == [])
    chk("CTI expirado não casa (at=+400d)",
        s.match_event(ev(4, 0, **{"source.ip": "192.0.2.66"}),
                      at=BASE + timedelta(days=400)) == [])

    # Scoring: extremos, gaps, monotonicidade, SLA KEV
    worst = VulnerabilityRecord(
        id="CVE-2099-00001", cvss_score=10.0, epss_score=1.0, epss_percentile=1.0,
        kev=True, kev_ransomware=True, kev_due_date=BASE - timedelta(days=3))
    a = score_risk(worst, "internet", asset_criticality="critical", now=BASE)
    chk("score máximo sintético = 100/P1/SLA 1d (KEV vencido)",
        a.score == 100.0 and a.band == "critical" and a.sla_days == 1 and a.kev_overdue)
    sparse = score_risk(VulnerabilityRecord(id="CVE-2099-00002", cvss_severity="high"),
                        now=BASE)
    chk("score esparso sinaliza data_gaps (sem inventar EPSS/CVSS)",
        len(sparse.data_gaps) == 2 and sparse.score < 45)
    scores = [score_risk(VulnerabilityRecord(id=f"CVE-2099-0001{i}", cvss_score=v),
                         now=BASE).score for i, v in enumerate([2.0, 5.0, 7.5, 9.8])]
    chk("score monotônico em CVSS", scores == sorted(scores))
    ranked = rank_records([VulnerabilityRecord(id="CVE-2099-00003", cvss_score=5.0),
                           worst], now=BASE)
    chk("rank_records: pior primeiro", ranked[0][0].canonical_id == "CVE-2099-00001")

    for name, ok in checks:
        print(f"- [{'OK' if ok else 'FALHOU'}] {name}")
    passed = sum(ok for _, ok in checks)
    print(f"\n**Qualidade: {passed}/{len(checks)} checagens OK.**")
    RESULTS.append({"section": "qualidade", "scenario": "checagens",
                    "ops": len(checks), "seconds": 0, "ops_per_s": None,
                    "us_per_op": None, "extra": f"{passed}/{len(checks)} OK"})
    assert passed == len(checks), "checagem de qualidade falhou — ver acima"
    _ = start


# ------------------------------------------------------------- correlação
def bench_correlation(quick: bool) -> None:
    start = section("1. Correlação — vazão realista (event_count gte=5, janela 5m)")
    n = 20_000 if quick else 60_000
    for groups in (10, 1_000, 10_000):
        events = [ev(i, i * 0.01, **{"user.name": f"user{i % groups}",
                                     "source.ip": f"192.0.2.{i % 250}"})
                  for i in range(n)]

        def run(events=events):
            co, alerts = Correlator([corr_rule(thr=5, group=("user.name",))]), 0
            for e in events:
                alerts += len(co.feed("r1", e))
            return alerts, len(co._buffers)

        timed("correlacao", f"event_count {groups:,} grupos", n, run, repeats=3,
              extra_fn=lambda out: f"alertas={out[0]} buffers={out[1]:,}")
    # latência por chamada no cenário de 1k grupos
    events = [ev(i, i * 0.01, **{"user.name": f"user{i % 1000}",
                                 "source.ip": f"192.0.2.{i % 250}"})
              for i in range(20_000)]
    co = Correlator([corr_rule(thr=5, group=("user.name",))])
    timed_lat("correlacao", "event_count 1k grupos (latência/chamada)",
              events, lambda e: co.feed("r1", e))
    flush(start)

    start = section("2. Correlação — escala com buffer quente (1 grupo, limiar nunca atinge)")
    print("Pior caso: janela longa (1h), hits a cada 10ms no mesmo grupo, "
          "threshold inalcançável / sequência incompleta. O buffer cresce "
          "sem disparar; mede o custo de reavaliar o buffer a cada hit.\n")
    sizes = [500, 1000, 2000, 4000] if quick else [1000, 2000, 4000, 8000]
    for typ, rule, feed_id in [
            ("event_count", corr_rule(thr=10**9, span="1h", group=("user.name",)), "r1"),
            ("temporal_ordered",
             corr_rule(typ="temporal_ordered", rules=("r1", "r2", "r3"), thr=0,
                       span="1h", group=("user.name",)), None)]:
        for n in sizes:
            events = [ev(i, i * 0.01, **{"user.name": "u"}) for i in range(n)]

            def run(events=events, rule=rule, feed_id=feed_id):
                co = Correlator([rule])
                for i, e in enumerate(events):
                    co.feed(feed_id or ("r1" if i % 2 == 0 else "r2"), e)
                return sum(len(b) for b in co._buffers.values())

            timed("correlacao-escala", f"{typ} buffer={n:,}", n, run,
                  extra_fn=lambda out: f"hits retidos={out:,}")
    for n in ([250, 500, 1000, 2000] if quick else [500, 1000, 2000, 4000]):
        rule = corr_rule(typ="value_count", thr=10**9, span="1h",
                         group=("user.name",), field="destination.port")
        events = [ev(i, i * 0.01, **{"user.name": "u", "destination.port": i})
                  for i in range(n)]

        def run(events=events, rule=rule):
            co = Correlator([rule])
            for e in events:
                co.feed("r1", e)
            return sum(len(b) for b in co._buffers.values())

        timed("correlacao-escala", f"value_count buffer={n:,}", n, run,
              extra_fn=lambda out: f"hits retidos={out:,}")
    flush(start)

    start = section("3. Correlação — nº de regras e custo fixo por feed")
    e = ev(0, 0, **{"user.name": "u", "source.ip": "192.0.2.1"})
    for nrules in (10, 100, 500):
        rules = [corr_rule(rid=f"c{i}", rules=(f"det-{i}",)) for i in range(nrules)]
        for label, rid in [("casa a última", f"det-{nrules - 1}"), ("não casa nenhuma", "det-zzz")]:
            co = Correlator(rules)
            m = 10_000
            timed("correlacao-regras", f"{nrules} regras corr., feed {label}", m,
                  lambda co=co, rid=rid, m=m: [co.feed(rid, e) for _ in range(m)],
                  repeats=3)
    timed("correlacao-regras", "parse_timespan('5m') isolado", 50_000,
          lambda: [parse_timespan("5m") for _ in range(50_000)], repeats=3,
          extra_fn=lambda _: "chamado a cada feed()")
    flush(start)

    start = section("4. Correlação — memória por grupo (sem eviction)")
    groups = 20_000 if quick else 50_000
    tracemalloc.start()
    snap0 = tracemalloc.take_snapshot()
    co = Correlator([corr_rule(thr=5)])
    for i in range(groups):
        co.feed("r1", ev(i, 0, **{"user.name": f"user{i}",
                                  "source.ip": f"192.0.2.{i % 250}"}))
    snap1 = tracemalloc.take_snapshot()
    diff = sum(x.size_diff for x in snap1.compare_to(snap0, "filename"))
    tracemalloc.stop()
    n_buffers = len(co._buffers)
    # tempo avança 1 dia sem hit novo nos grupos: nada é purgado
    co.feed("r1", ev(groups, 86_400, **{"user.name": "outro", "source.ip": "192.0.2.1"}))
    print(f"- {groups:,} grupos (1 hit cada): **{diff / 1e6:.1f} MB** "
          f"({diff / groups:,.0f} B/grupo), buffers={n_buffers:,}")
    print(f"- Após +1 dia e 1 hit em grupo novo: buffers={len(co._buffers):,} "
          "(expiração só ocorre no próximo hit do próprio grupo; "
          "não há purge/TTL de grupos).")
    RESULTS.append({"section": "correlacao-memoria", "scenario": f"{groups:,} grupos",
                    "ops": groups, "seconds": 0, "ops_per_s": None,
                    "us_per_op": None,
                    "extra": f"{diff / 1e6:.1f}MB {diff / groups:.0f}B/grupo"})


# ------------------------------------------------------------------- CTI
def build_store(n: int, cidr_share: float = 0.0) -> IndicatorStore:
    """Store misto sintético: ipv4/domain/sha256 (+ fração CIDR)."""
    s = IndicatorStore()
    n_cidr = int(n * cidr_share)
    for i in range(n_cidr):
        s.add_record({"type": "ipv4-cidr",
                      "value": f"10.{(i >> 8) & 255}.{i & 255}.0/24",
                      "confidence": 90, "source": "bench"}, now=BASE)
    rest = n - n_cidr
    for i in range(rest):
        kind = i % 3
        if kind == 0:
            rec = {"type": "ipv4", "value": f"10.{(i >> 8) & 255}.{i & 255}.7"}
        elif kind == 1:
            rec = {"type": "domain", "value": f"bad{i}.example.invalid"}
        else:
            rec = {"type": "sha256",
                   "value": hashlib.sha256(f"ioc{i}".encode()).hexdigest()}
        s.add_record({**rec, "confidence": 90, "source": "bench"}, now=BASE)
    return s


FULL_MISS = {"source.ip": "192.0.2.9", "destination.ip": "198.51.100.9",
             "dns.question.name": "ok.example.invalid",
             "url.full": "https://ok.example.invalid/x",
             "file.hash.sha256": "a" * 64, "user.email": "a@ok.example.invalid",
             "message": "login ok"}


def bench_cti(quick: bool) -> None:
    start = section("5. CTI — match_event vs tamanho do store (evento benigno, miss)")
    print("Evento completo (2 IPs + DNS + URL + hash + e-mail + mensagem) "
          "que **não** casa nenhum IOC — o caminho comum do SOC.\n")
    e = ev(0, 0, **FULL_MISS)
    for size in ([1000, 10_000] if quick else [1000, 10_000, 50_000, 100_000]):
        s = build_store(size)
        m = max(100, min(2000, 2_000_000 // size))
        timed("cti-escala", f"store misto {size:,} IOCs, full miss", m,
              lambda s=s, m=m: [s.match_event(e, at=BASE) for _ in range(m)],
              repeats=3 if size <= 10_000 else 1)
    # hit exato de IP não varre o store (atalho) — contraste
    s = build_store(10_000)
    hit = ev(0, 0, **{**FULL_MISS, "source.ip": "10.0.0.7"})
    timed("cti-escala", "store 10k, full com hit exato de IP", 1000,
          lambda: [s.match_event(hit, at=BASE) for _ in range(1000)], repeats=3,
          extra_fn=lambda _: "destination.ip segue miss")
    flush(start)

    start = section("6. CTI — custo dos CIDRs no match de IP (miss)")
    e_ip = ev(0, 0, **{"source.ip": "192.0.2.9"})
    for n_cidr in ([0, 100, 1000] if quick else [0, 100, 1000, 5000]):
        s = build_store(n_cidr, cidr_share=1.0) if n_cidr else build_store(1000)
        m = 2000 if n_cidr == 0 else max(30, min(1000, 200_000 // n_cidr))
        label = f"{n_cidr:,} CIDRs" if n_cidr else "0 CIDR (store 1k misto)"
        timed("cti-cidr", f"1 IP miss, {label}", m,
              lambda s=s, m=m: [s.match_event(e_ip, at=BASE) for _ in range(m)],
              repeats=3 if n_cidr <= 100 else 1)
    flush(start)

    start = section("7. CTI — custo por campo (store misto 10k, miss salvo indicado)")
    s = build_store(10_000)
    cases = [
        ("evento vazio", {}, {}),
        ("1 IP miss", {"source.ip": "192.0.2.9"}, {}),
        ("1 IP hit exato", {"source.ip": "10.0.0.7"}, {}),
        ("domínio miss", {"dns.question.name": "ok.example.invalid"}, {}),
        ("domínio suffix hit", {"dns.question.name": "x.bad1.example.invalid"}, {}),
        ("URL miss", {"url.full": "https://ok.example.invalid/a?b=1"}, {}),
        ("hash sha256 miss", {"file.hash.sha256": "a" * 64}, {}),
        ("mensagem curta", {"message": "login failed for user bob"}, {}),
        ("mensagem 8 KiB", {"message": ("lorem ipsum dolor sit amet " * 300)[:8192]}, {}),
        ("full miss", FULL_MISS, {}),
        ("full miss scan_text=False", FULL_MISS, {"scan_text": False}),
    ]
    m = 500 if quick else 1000
    for label, fields, kw in cases:
        e = ev(0, 0, **fields)
        timed("cti-campos", label, m,
              lambda e=e, kw=kw, m=m: [s.match_event(e, at=BASE, **kw)
                                       for _ in range(m)],
              repeats=3)
    for label, typ, val in [("lookup ipv4 hit", "ipv4", "10.0.0.7"),
                            ("lookup domain", "domain", "BAD1.example.invalid."),
                            ("lookup sha256 miss", "sha256", "A" * 64)]:
        timed("cti-campos", label, 5000,
              lambda typ=typ, val=val: [s.lookup(typ, val, at=BASE) for _ in range(5000)],
              repeats=3)
    flush(start)

    start = section("8. CTI — ingestão (add_record) e memória")
    n = 5000 if quick else 10_000
    gens = {
        "ipv4": lambda i: {"type": "ipv4", "value": f"10.{(i >> 8) & 255}.{i & 255}.7"},
        "domain": lambda i: {"type": "domain", "value": f"bad{i}.example.invalid"},
        "sha256": lambda i: {"type": "sha256",
                             "value": hashlib.sha256(str(i).encode()).hexdigest()},
        "url": lambda i: {"type": "url", "value": f"https://bad{i}.example.invalid/x?y=1"},
        "email": lambda i: {"type": "email", "value": f"user{i}@bad.example.invalid"},
        "ipv4-cidr": lambda i: {"type": "ipv4-cidr",
                                "value": f"10.{(i >> 8) & 255}.{i & 255}.0/24"},
    }
    for typ, gen in gens.items():
        recs = [{**gen(i), "confidence": 90, "source": "bench"} for i in range(n)]

        def run(recs=recs):
            store = IndicatorStore()
            for r in recs:
                store.add_record(r, now=BASE)
            return len(store)

        timed("cti-ingest", f"add_record {typ} x{n:,}", n, run, repeats=3,
              extra_fn=lambda out: f"store={out:,}")
    # reingestão idêntica (dedupe/merge)
    recs = [{**gens["domain"](i), "confidence": 90, "source": "bench"} for i in range(n)]
    store = IndicatorStore()
    for r in recs:
        store.add_record(r, now=BASE)
    timed("cti-ingest", f"reingestão domain x{n:,} (merge)", n,
          lambda: [store.add_record(r, now=BASE) for r in recs], repeats=3)
    flush(start)

    groups = 20_000 if quick else 50_000
    tracemalloc.start()
    snap0 = tracemalloc.take_snapshot()
    store = IndicatorStore()
    for i in range(groups):
        store.add_record({"type": "domain", "value": f"bad{i}.example.invalid",
                          "confidence": 90, "source": "feed-a", "tags": ["c2"]},
                         now=BASE)
    snap1 = tracemalloc.take_snapshot()
    diff = sum(x.size_diff for x in snap1.compare_to(snap0, "filename"))
    tracemalloc.stop()
    print(f"\n- Memória CTI: {groups:,} domínios = **{diff / 1e6:.1f} MB** "
          f"({diff / groups:,.0f} B/indicador).")
    RESULTS.append({"section": "cti-memoria", "scenario": f"{groups:,} domínios",
                    "ops": groups, "seconds": 0, "ops_per_s": None,
                    "us_per_op": None,
                    "extra": f"{diff / 1e6:.1f}MB {diff / groups:.0f}B/ind"})


# --------------------------------------------------------------- scoring
def bench_scoring(quick: bool) -> None:
    start = section("9. Scoring de vulnerabilidades")
    rng = random.Random(SEED)
    full = VulnerabilityRecord(
        id="CVE-2099-10001", cvss_score=9.8, cvss_severity="critical",
        epss_score=0.9, epss_percentile=0.99, kev=True, kev_ransomware=True,
        kev_due_date=BASE - timedelta(days=1))
    sparse = VulnerabilityRecord(id="CVE-2099-10002", cvss_severity="high")
    ctx = ExposureContext("internet", "critical")
    m = 30_000
    timed("scoring", "score_risk completo (exposure str)", m,
          lambda: [score_risk(full, "internet", asset_criticality="critical",
                              now=BASE) for _ in range(m)], repeats=3)
    timed("scoring", "score_risk completo (ctx pré-construído)", m,
          lambda: [score_risk(full, ctx, now=BASE) for _ in range(m)], repeats=3)
    timed("scoring", "score_risk esparso (só rótulo)", m,
          lambda: [score_risk(sparse, ctx, now=BASE) for _ in range(m)], repeats=3)
    timed("scoring", "ExposureContext() isolado", m,
          lambda: [ExposureContext("internet", "critical") for _ in range(m)],
          repeats=3, extra_fn=lambda _: "recriado por registro no rank_records")
    timed("scoring", "cvss_v3_base_score(vetor)", m,
          lambda: [cvss_v3_base_score(
              "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") for _ in range(m)],
          repeats=3)
    timed("scoring", "VulnerabilityRecord(...) completo", 10_000,
          lambda: [VulnerabilityRecord(
              id=f"CVE-2099-{20000 + i}", title="t" * 80, description="d" * 400,
              cvss_score=7.5, epss_score=0.5, epss_percentile=0.9, kev=True,
              references=["https://example.invalid/a"] * 5, cwe_ids=["CWE-79"])
              for i in range(10_000)], repeats=3,
          extra_fn=lambda _: "construção/validação, p/ comparar c/ score")
    flush(start)

    start = section("10. rank_records — escala e distribuição de bandas")
    print("População sintética: CVSS U(0,10), EPSS ~ U^3, 5% KEV.\n")
    for n in ([1000, 10_000] if quick else [1000, 10_000, 50_000]):
        recs = [VulnerabilityRecord(
            id=f"CVE-2099-{10000 + i}", cvss_score=rng.uniform(0, 10),
            epss_score=rng.random() ** 3, epss_percentile=rng.random(),
            kev=rng.random() < 0.05) for i in range(n)]

        def run(recs=recs):
            return Counter(a.band for _, a in rank_records(recs, now=BASE))

        timed("rank", f"rank_records {n:,}", n, run, repeats=3,
              extra_fn=lambda bands: " ".join(
                  f"{b}={bands.get(b, 0):,}" for b in
                  ("critical", "high", "medium", "low", "informational")))
    flush(start)


# ---------------------------------------------------------------- engine
def bench_engine(quick: bool) -> None:
    start = section("11. Engine ponta a ponta (regras + correlação [+ CTI])")
    rng = random.Random(SEED)

    def make_rules(n_det: int) -> list[Rule]:
        rules = [Rule.from_dict({
            "id": f"det-{i}", "title": f"d{i}", "level": "medium",
            "detection": {"selection": {"event.action": f"act{i}",
                                        "event.outcome": "failure"},
                          "condition": "selection"}}) for i in range(n_det)]
        rules += [corr_rule(rid=f"corr-{i}", rules=(f"det-{i}",), thr=5)
                  for i in range(5)]
        return rules

    def make_events(n: int) -> list[Event]:
        return [ev(i, i * 0.005, **{
            "event.action": f"act{rng.randrange(60)}",
            "event.outcome": rng.choice(["failure", "success"]),
            "user.name": f"user{rng.randrange(500)}",
            "source.ip": f"192.0.2.{rng.randrange(250)}",
            "destination.ip": "198.51.100.9",
            "dns.question.name": "ok.example.invalid",
            "message": "login attempt"}) for i in range(n)]

    n = 3000 if quick else 10_000
    for n_det in (10, 50, 200):
        rules, events = make_rules(n_det), make_events(n)

        def run(rules=rules, events=events):
            eng = Engine(rules)
            for e in events:
                eng.process(e)
            return dict(eng.stats)

        timed("engine", f"{n_det} regras det. + 5 corr., sem CTI", n, run,
              repeats=3 if n_det <= 50 else 1,
              extra_fn=lambda st: f"deteccoes={st['detections']} alertas={st['alerts']}")
    # latência por evento, 50 regras
    eng, events = Engine(make_rules(50)), make_events(5000)
    timed_lat("engine", "50 regras det. (latência/evento)", events,
              lambda e: eng.process(e), extra_fn=lambda: f"stats={eng.stats}")
    # com CTI 10k (miss): o gargalo esperado
    store = build_store(10_000)
    events = make_events(1000 if quick else 2000)

    def run_cti(events=events, store=store):
        eng = Engine(make_rules(50), cti_store=store)
        for e in events:
            eng.process(e)
        return dict(eng.stats)

    timed("engine", "50 regras det. + CTI 10k IOCs (miss)", len(events), run_cti,
          extra_fn=lambda st: f"cti_matches={st['cti_matches']}")
    flush(start)


def profile_top(label: str, fn, top: int = 8) -> None:
    pr = cProfile.Profile()
    pr.enable()
    fn()
    pr.disable()
    buf = io.StringIO()
    pstats.Stats(pr, stream=buf).sort_stats("tottime").print_stats(top)
    print(f"\n### cProfile — {label} (top {top} por tottime)\n")
    print("```")
    for line in buf.getvalue().splitlines():
        if line.strip() and "function calls" not in line and "Ordered by" not in line \
                and "List reduced" not in line:
            print(line.rstrip())
    print("```")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--quick", action="store_true", help="cenários reduzidos")
    ap.add_argument("--json", metavar="PATH", help="grava resultados em JSON")
    ap.add_argument("--no-profile", action="store_true")
    args = ap.parse_args()
    global QUICK
    QUICK = args.quick

    print("# Benchmark sintético ORI SIEM — correlação, CTI match, scoring")
    print(f"\nPython {sys.version.split()[0]} · seed={SEED} · "
          f"modo={'quick' if args.quick else 'completo'} · sem rede/dados reais")
    t0 = time.perf_counter()
    quality_checks()
    bench_correlation(args.quick)
    bench_cti(args.quick)
    bench_scoring(args.quick)
    bench_engine(args.quick)
    if not args.no_profile:
        store = build_store(10_000)
        e = ev(0, 0, **FULL_MISS)
        n_prof = 300 if args.quick else 1000
        profile_top(f"CTI match_event full miss, store 10k (x{n_prof})",
                    lambda: [store.match_event(e, at=BASE) for _ in range(n_prof)])
        rng = random.Random(SEED)
        rules = [Rule.from_dict({
            "id": f"det-{i}", "title": "t", "level": "medium",
            "detection": {"selection": {"event.action": f"act{i}",
                                        "event.outcome": "failure"},
                          "condition": "selection"}}) for i in range(50)]
        rules.append(corr_rule(rid="corr", rules=("det-0",), thr=5))
        eng = Engine(rules)
        events = [ev(i, i * 0.005, **{"event.action": f"act{rng.randrange(60)}",
                                      "event.outcome": "failure",
                                      "user.name": f"u{rng.randrange(500)}",
                                      "source.ip": "192.0.2.1"})
                  for i in range(2000 if args.quick else 5000)]
        profile_top("Engine.process, 50 regras det. (eventos sintéticos)",
                    lambda: [eng.process(x) for x in events])
    print(f"\nTempo total do benchmark: {time.perf_counter() - t0:.1f}s")
    if args.json:
        Path(args.json).write_text(json.dumps(RESULTS, indent=2, ensure_ascii=False),
                                   encoding="utf-8")
        print(f"JSON: {args.json} ({len(RESULTS)} cenários)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
