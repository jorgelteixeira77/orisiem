#!/usr/bin/env python3
"""Benchmark sintético local de ingestão/parsing do ORI SIEM.

Sem rede e sem dados reais: todos os registros são gerados deterministicamente
(IPs de documentação RFC 5737: 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24).
Mede, por formato, throughput de ``parse_any`` (detecção + parse + normalização
ECS/OCSF-like), componentes isolados, latência por registro, memória
(tracemalloc/RSS) e um perfil cProfile do caminho misto.

Uso:
    python3 scripts/bench_ingest_quality.py                 # padrão moderado
    python3 scripts/bench_ingest_quality.py --n 2000 --repeats 1   # rápido
    python3 scripts/bench_ingest_quality.py --json-out /tmp/bench.json

Não edita código de produção; só importa ``src/siem_soar``.
"""
from __future__ import annotations

import argparse
import cProfile
import gc
import io
import os
import uuid
import json
import pstats
import resource
import statistics
import sys
import time
import tracemalloc
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from siem_soar.ingest import (  # noqa: E402
    SchemaRegistry, detect_format, normalize_fields, parse_any, parse_many,
    parse_timestamp_any,
)

BASE = datetime(2026, 12, 25, 21, 0, 0, tzinfo=timezone.utc)


def _ts(i: int) -> str:
    """Timestamp ISO-8601 UTC (sufixo Z) de BASE + i segundos."""
    return (BASE + timedelta(seconds=i)).isoformat().replace("+00:00", "Z")


def _ip(i: int, net: str = "203.0.113") -> str:
    """IP sintético determinístico na rede de documentação `net` (RFC 5737)."""
    return f"{net}.{(i % 250) + 1}"


# ------------------------------------------------------------ geradores
def gen_jsonl(i: int) -> str:
    """Registro i em JSON ECS-like plano (logon)."""
    return json.dumps({
        "@timestamp": _ts(i), "event.action": "logon",
        "event.outcome": "failure" if i % 3 else "success",
        "user.name": f"user{i % 500:03d}", "source.ip": _ip(i),
        "source.port": 40000 + (i % 20000), "host.name": f"srv-{i % 40:02d}",
        "message": "Failed password for user from remote host port ssh2",
    }, separators=(",", ":"))


def gen_json_nested(i: int) -> str:
    """Registro i em JSON aninhado (event/user/source/...)."""
    return json.dumps({
        "@timestamp": _ts(i),
        "event": {"action": "logon", "outcome": "failure", "category": "authentication"},
        "user": {"name": f"user{i % 500:03d}", "domain": "corp.example"},
        "source": {"ip": _ip(i), "port": 40000 + (i % 20000)},
        "destination": {"ip": _ip(i, "192.0.2"), "port": 443},
        "host": {"name": f"srv-{i % 40:02d}", "os": {"name": "linux"}},
        "process": {"name": "sshd", "pid": 1000 + (i % 5000)},
        "message": "authentication failed for user",
    }, separators=(",", ":"))


def gen_cloudtrail(i: int) -> str:
    """Registro i estilo AWS CloudTrail ConsoleLogin."""
    return json.dumps({
        "eventVersion": "1.08", "eventTime": _ts(i),
        "eventSource": "signin.example.com", "eventName": "ConsoleLogin",
        "awsRegion": "sa-east-1", "sourceIPAddress": _ip(i),
        "userAgent": "Mozilla/5.0", "errorCode": "FailedAuthentication",
        "errorMessage": "Failed authentication",
        "recipientAccountId": "123456789012",
        "userIdentity": {"type": "IAMUser", "principalId": f"AID{i % 9999:04d}",
                         "accountId": "123456789012",
                         "userName": f"user{i % 500:03d}"},
    }, separators=(",", ":"))


def gen_syslog3164(i: int) -> str:
    """Registro i em syslog RFC 3164 (sshd)."""
    t = BASE + timedelta(seconds=i)
    return (f"Dec {t.day:2d} {t:%H:%M:%S} srv-{i % 40:02d} sshd[{1000 + i % 5000}]: "
            f"Failed password for user{i % 500:03d} from {_ip(i)} "
            f"port {40000 + i % 20000} ssh2")


def gen_syslog5424(i: int) -> str:
    """Registro i em syslog RFC 5424 com structured data."""
    return (f"<134>1 {_ts(i)} srv-{i % 40:02d} sshd {1000 + i % 5000} ID{i % 999} "
            f'[exampleSDID@32473 iut="{i % 10}" eventSource="auth"] '
            f"Failed password for user{i % 500:03d} from {_ip(i)} port 22 ssh2")


def gen_cef(i: int) -> str:
    """Registro i em CEF (firewall, conexão negada)."""
    return (f"CEF:0|ExampleVendor|ExampleFW|1.0|100|Connection denied|7|"
            f"src={_ip(i)} dst={_ip(i, '192.0.2')} spt={40000 + i % 20000} dpt=443 "
            f"proto=TCP act=deny suser=user{i % 500:03d} shost=srv-{i % 40:02d} "
            f"rt={1766700000000 + i * 1000} msg=connection denied by policy")


def gen_leef(i: int) -> str:
    """Registro i em LEEF (firewall, conexão negada)."""
    return (f"LEEF:1.0|ExampleVendor|ExampleFW|1.0|100|"
            f"src={_ip(i)} dst={_ip(i, '192.0.2')} spt={40000 + i % 20000} dpt=443 "
            f"proto=TCP act=deny suser=user{i % 500:03d} "
            f"rt={1766700000000 + i * 1000} msg=connection denied")


def gen_apache(i: int) -> str:
    """Registro i em Apache combined log format."""
    t = BASE + timedelta(seconds=i)
    return (f'{_ip(i)} - user{i % 500:03d} [{t:%d/%b/%Y:%H:%M:%S} +0000] '
            f'"GET /api/v1/items/{i % 10000}?page={i % 50} HTTP/1.1" '
            f'{200 if i % 5 else 404} {500 + i % 9000} '
            f'"https://referrer.example/start" "Mozilla/5.0 (X11; Linux x86_64)"')


def gen_kv(i: int) -> str:
    """Registro i em key=value de firewall."""
    return (f"timestamp={_ts(i)} src_ip={_ip(i)} dst_ip={_ip(i, '192.0.2')} "
            f"src_port={40000 + i % 20000} dst_port=443 proto=TCP action=deny "
            f"user=user{i % 500:03d} host=srv-{i % 40:02d} bytes={500 + i % 9000} "
            f"rule=block-egress")


def gen_windows_xml(i: int) -> str:
    """Registro i em Windows Event XML (4625, falha de logon)."""
    return (
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
        "<System><Provider Name=\"Microsoft-Windows-Security-Auditing\"/>"
        "<EventID>4625</EventID><Level>4</Level>"
        f'<TimeCreated SystemTime="{_ts(i)}"/>'
        f"<Computer>srv-{i % 40:02d}.corp.example</Computer>"
        "<Channel>Security</Channel></System><EventData>"
        f'<Data Name="TargetUserName">user{i % 500:03d}</Data>'
        f'<Data Name="IpAddress">{_ip(i)}</Data>'
        f'<Data Name="WorkstationName">ws-{i % 200:03d}</Data>'
        '<Data Name="LogonType">3</Data>'
        '<Data Name="ProcessName">C:\\Windows\\System32\\svchost.exe</Data>'
        "</EventData></Event>")


def gen_text(i: int) -> str:
    """Registro i em texto livre (WARNING de autenticação)."""
    return (f"{_ts(i)} WARNING authentication failed for user{i % 500:03d} "
            f"from {_ip(i)} on srv-{i % 40:02d} after multiple attempts")


# nome do formato -> gerador; MIXED compõe o caminho misto de 5 formatos
GENERATORS = {
    "jsonl_ecs": gen_jsonl,
    "json_nested": gen_json_nested,
    "aws_cloudtrail_json": gen_cloudtrail,
    "syslog_rfc3164": gen_syslog3164,
    "syslog_rfc5424": gen_syslog5424,
    "cef": gen_cef,
    "leef": gen_leef,
    "apache_combined": gen_apache,
    "key_value_fw": gen_kv,
    "windows_event_xml": gen_windows_xml,
    "text_free": gen_text,
}
MIXED = ("jsonl_ecs", "syslog_rfc3164", "cef", "apache_combined", "key_value_fw")


def make_records(name: str, n: int) -> list[str]:
    """n registros do formato `name`; mixed_5fmt alterna os formatos de MIXED."""
    if name == "mixed_5fmt":
        gens = [GENERATORS[g] for g in MIXED]
        return [gens[i % len(gens)](i) for i in range(n)]
    gen = GENERATORS[name]
    return [gen(i) for i in range(n)]


def make_csv_text(n: int) -> str:
    """CSV com cabeçalho de n linhas (só parseável via parse_many)."""
    lines = ["timestamp,src_ip,dst_ip,src_port,dst_port,action,user,host,bytes"]
    for i in range(n):
        lines.append(f"{_ts(i)},{_ip(i)},{_ip(i, '192.0.2')},"
                     f"{40000 + i % 20000},443,deny,user{i % 500:03d},"
                     f"srv-{i % 40:02d},{500 + i % 9000}")
    return "\n".join(lines)


# ------------------------------------------------------------ medição
def bench(fn, repeats: int) -> dict:
    """fn() -> (n_ok, n_total). Retorna mediana de tempo entre repetições."""
    times, ok, total = [], 0, 0
    for _ in range(repeats):
        gc.collect()
        t0 = time.perf_counter()
        ok, total = fn()
        times.append(time.perf_counter() - t0)
    med = statistics.median(times)
    return {"seconds_median": med, "seconds_all": times,
            "eps": total / med if med else 0.0,
            "us_per_event": med / total * 1e6 if total else 0.0,
            "ok": ok, "total": total}


def parse_discard(records: list[str]):
    """Callable p/ bench(): parse_any em cada registro, descartando o evento."""
    def run():
        """Executa o parse de todos os registros do benchmark."""
        ok = 0
        for r in records:
            if parse_any(r, source="bench").event is not None:
                ok += 1
        return ok, len(records)
    return run


def pct(sorted_vals: list[float], q: float) -> float:
    """Percentil aproximado (índice truncado) de lista já ordenada; 0.0 se vazia."""
    if not sorted_vals:
        return 0.0
    k = min(len(sorted_vals) - 1, int(q * len(sorted_vals)))
    return sorted_vals[k]


def run_interleaved(n: int, rounds: int = 5) -> int:
    """Round-robin: chunks de cada formato alternados (ordem rotacionada),
    para contenção de CPU da VM não punir um formato só."""
    chunk = max(100, n // rounds)
    total = chunk * rounds
    names = [*GENERATORS, "mixed_5fmt"]
    data = {name: make_records(name, total) for name in names}
    csv_chunks = [make_csv_text(chunk) for _ in range(rounds)]
    for r in make_records("mixed_5fmt", 500):
        parse_any(r, source="warmup")
    print(f"# interleaved round-robin — {total}/formato em {rounds} chunks "
          f"de {chunk}, loadavg={[round(x, 2) for x in os.getloadavg()]}")
    print("| formato | eps | µs/evento | ok |")
    print("|---|---:|---:|---:|")
    times = {name: 0.0 for name in names}
    oks = {name: 0 for name in names}
    csv_time = csv_ok = 0
    for rnd in range(rounds):
        order = names[rnd % len(names):] + names[:rnd % len(names)]
        for name in order:
            recs = data[name][rnd * chunk:(rnd + 1) * chunk]
            t0 = time.perf_counter()
            oks[name] += sum(1 for r in recs
                             if parse_any(r, source="bench").event)
            times[name] += time.perf_counter() - t0
        t0 = time.perf_counter()
        csv_ok += len(parse_many(csv_chunks[rnd], source="bench").events)
        csv_time += time.perf_counter() - t0
    for name in sorted(names, key=lambda x: times[x]):
        print(f"| {name} | {total / times[name]:,.0f} "
              f"| {times[name] / total * 1e6:.1f} | {oks[name]}/{total} |")
    print(f"| csv_header_parse_many | {total / csv_time:,.0f} "
          f"| {csv_time / total * 1e6:.1f} | {csv_ok}/{total} |")
    del data

    # A/B interleaved: descarte vs retém vs retém+schema; limpo vs 5% inválido
    mixed = make_records("mixed_5fmt", total)
    jsonl = make_records("jsonl_ecs", total)
    dirty = list(jsonl)
    for i in range(0, total, 20):
        dirty[i] = '{"@timestamp": "2026-12-25", "user.name": '
    schema = SchemaRegistry()
    arms = {
        "mixed parse_any descarte": lambda recs: sum(
            1 for r in recs if parse_any(r, source="bench").event),
        "mixed parse_many retém": lambda recs: len(
            parse_many(recs, source="bench").events),
        "mixed parse_many+SchemaRegistry": lambda recs: len(
            parse_many(recs, source="bench", schema=schema).events),
        "jsonl limpo parse_any": lambda recs: sum(
            1 for r in recs if parse_any(r, source="bench").event),
        "jsonl 5% inválido parse_any": lambda recs: sum(
            1 for r in recs if parse_any(r, source="bench").event),
    }
    sources = [mixed, mixed, mixed, jsonl, dirty]
    print("\n| A/B interleaved | eps | µs/evento | ok |")
    print("|---|---:|---:|---:|")
    ab_time = [0.0] * len(arms)
    ab_ok = [0] * len(arms)
    for rnd in range(rounds):
        for idx, (label, fn) in enumerate(arms.items()):
            recs = sources[idx][rnd * chunk:(rnd + 1) * chunk]
            t0 = time.perf_counter()
            ab_ok[idx] += fn(recs)
            ab_time[idx] += time.perf_counter() - t0
    for idx, label in enumerate(arms):
        print(f"| {label} | {total / ab_time[idx]:,.0f} "
              f"| {ab_time[idx] / total * 1e6:.1f} | {ab_ok[idx]}/{total} |")
    return 0



def main() -> int:
    """CLI: throughput por formato/componentes, latência, memória e perfil; --json-out grava o resumo."""
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--n", type=int, default=5000, help="registros/formato")
    ap.add_argument("--repeats", type=int, default=3)
    ap.add_argument("--mem-n", type=int, default=10000)
    ap.add_argument("--profile-n", type=int, default=5000)
    ap.add_argument("--json-out", type=Path, default=None)
    ap.add_argument("--interleaved", action="store_true",
                    help="só a rodada round-robin (espalha contenção de CPU "
                         "entre formatos) + A/B parse_many/schema/quarentena")
    args = ap.parse_args()
    n, reps = args.n, args.repeats
    if args.interleaved:
        return run_interleaved(n)
    results: dict = {"n_per_format": n, "repeats": reps,
                     "python": sys.version.split()[0], "formats": {}}

    results["loadavg"] = os.getloadavg()
    results["cpu_count"] = os.cpu_count()
    print(f"# bench_ingest_quality — n={n}/formato, repeats={reps} (mediana), "
          f"Python {results['python']}, single-thread, dados sintéticos, "
          f"cpus={os.cpu_count()}, loadavg={[round(x,2) for x in os.getloadavg()]}\n")

    # warmup (imports/regex já compilados, caches de alias)
    for r in make_records("mixed_5fmt", 500):
        parse_any(r, source="warmup")

    print("## parse_any por formato (detecção+parse+normalização, descarte)")
    print("| formato | B/reg | ok% | formato detectado | campos méd. | "
          "qualidade méd. | eps | µs/evento | MB/s |")
    print("|---|---:|---:|---|---:|---:|---:|---:|---:|")
    for name in [*GENERATORS, "mixed_5fmt"]:
        records = make_records(name, n)
        avg_bytes = sum(len(r.encode()) for r in records) / n
        sample = [parse_any(r, source="bench") for r in records[:100]]
        detected = sample[0].format
        fields_avg = statistics.mean(
            len(s.event.fields) for s in sample if s.event)
        quality = statistics.mean(
            s.event.fields.get("ori.quality", 0) for s in sample if s.event)
        res = bench(parse_discard(records), reps)
        res.update({"avg_bytes": avg_bytes, "detected": detected,
                    "fields_avg": fields_avg, "quality_avg": quality,
                    "mb_per_s": res["eps"] * avg_bytes / 1e6})
        results["formats"][name] = res
        print(f"| {name} | {avg_bytes:.0f} | {100 * res['ok'] / res['total']:.1f} "
              f"| {detected} | {fields_avg:.1f} | {quality:.3f} "
              f"| {res['eps']:,.0f} | {res['us_per_event']:.1f} "
              f"| {res['mb_per_s']:.2f} |")
        del records, sample

    # CSV com cabeçalho só existe via parse_many (DictReader -> dict)
    csv_text = make_csv_text(n)
    res = bench(lambda: (lambda b: (len(b.events),
                                    len(b.events) + len(b.quarantined)))(
        parse_many(csv_text, source="bench")), reps)
    avg_bytes = len(csv_text.encode()) / n
    res.update({"avg_bytes": avg_bytes, "detected": "csv(header)",
                "mb_per_s": res["eps"] * avg_bytes / 1e6})
    results["formats"]["csv_header_parse_many"] = res
    print(f"| csv_header_parse_many | {avg_bytes:.0f} | "
          f"{100 * res['ok'] / res['total']:.1f} | csv(header) | - | - "
          f"| {res['eps']:,.0f} | {res['us_per_event']:.1f} "
          f"| {res['mb_per_s']:.2f} |")
    del csv_text

    # ------------------------------------------------ componentes
    print("\n## Componentes (jsonl_ecs / mixed, mesmo n)")
    print("| caminho | eps | µs/evento | vs parse_any jsonl |")
    print("|---|---:|---:|---:|")
    jsonl = make_records("jsonl_ecs", n)
    mixed = make_records("mixed_5fmt", n)
    base_eps = results["formats"]["jsonl_ecs"]["eps"]
    comp: dict = {}

    def add(label, fn):
        """Mede um componente com bench() e imprime a linha comparativa."""
        r = bench(fn, reps)
        comp[label] = r
        print(f"| {label} | {r['eps']:,.0f} | {r['us_per_event']:.1f} "
              f"| {r['eps'] / base_eps:.2f}x |")

    add("json.loads puro (jsonl)",
        lambda: (sum(1 for r in jsonl if json.loads(r)), n))
    add("detect_format (jsonl)",
        lambda: (sum(1 for r in jsonl if detect_format(r)), n))
    add("detect_format (mixed)",
        lambda: (sum(1 for r in mixed if detect_format(r)), n))
    add("parse_any descarte (mixed)", parse_discard(mixed))
    add("parse_many lista, retém eventos (mixed)",
        lambda: (lambda b: (len(b.events), n))(parse_many(mixed, source="bench")))
    add("parse_many texto único \\n, retém (mixed)",
        lambda: (lambda b: (len(b.events), n))(
            parse_many("\n".join(mixed), source="bench")))
    add("parse_many + SchemaRegistry (mixed)",
        lambda: (lambda b: (len(b.events), n))(
            parse_many(mixed, source="bench", schema=SchemaRegistry())))
    events = parse_many(jsonl[:5000], source="bench").events
    add(f"serializar to_dict+json.dumps ({len(events)} pré-parseados)",
        lambda: (sum(1 for e in events
                     if json.dumps(e.to_dict(), default=str)), len(events)))
    add(f"fingerprint sha256 ({len(events)} pré-parseados)",
        lambda: (sum(1 for e in events if e.fingerprint()), len(events)))
    fields0 = json.loads(jsonl[0])
    add("normalize_fields isolado (mesmo dict jsonl)",
        lambda: (sum(1 for _ in range(n)
                     if normalize_fields(fields0, jsonl[0], "json", 0.98)), n))
    for label, samples in (
            ("parse_timestamp_any ISO-Z", [_ts(i) for i in range(n)]),
            ("parse_timestamp_any Apache %d/%b/%Y %z",
             [f"25/Dec/2026:21:{i % 60:02d}:{i % 60:02d} +0000" for i in range(n)]),
            ("parse_timestamp_any syslog3164 %b %d",
             [f"Dec 25 21:{i % 60:02d}:{i % 60:02d}" for i in range(n)])):
        add(label, lambda samples=samples: (
            sum(1 for v in samples if parse_timestamp_any(v)[0]), n))
    add("uuid4().hex[:16] (id do Event)",
        lambda: (sum(1 for _ in range(n) if uuid.uuid4().hex[:16]), n))
    results["components"] = comp
    del events

    # quarentena: 5% inválidos misturados ao jsonl
    dirty = list(jsonl)
    for i in range(0, n, 20):
        dirty[i] = '{"@timestamp": "2026-12-25", "user.name": '  # JSON truncado
    r = bench(parse_discard(dirty), reps)
    results["dirty_5pct_invalid_json"] = r
    print(f"\nQuarentena: jsonl com 5% JSON inválido -> {r['eps']:,.0f} eps, "
          f"ok {r['ok']}/{r['total']} ({100 * r['ok'] / r['total']:.1f}%)")
    del dirty, jsonl

    # ------------------------------------------------ latência/evento
    lat = []
    for rec in mixed[:5000]:
        t0 = time.perf_counter_ns()
        parse_any(rec, source="bench")
        lat.append((time.perf_counter_ns() - t0) / 1000.0)  # µs
    lat.sort()
    results["latency_us_mixed"] = {
        "p50": pct(lat, 0.50), "p95": pct(lat, 0.95),
        "p99": pct(lat, 0.99), "max": lat[-1],
        "mean": statistics.mean(lat)}
    print(f"\nLatência parse_any mixed (5k, por registro): "
          f"média {results['latency_us_mixed']['mean']:.1f} µs, "
          f"p50 {pct(lat, 0.50):.1f}, p95 {pct(lat, 0.95):.1f}, "
          f"p99 {pct(lat, 0.99):.1f}, max {lat[-1]:.1f} µs")

    # ------------------------------------------------ escala (descarte)
    print("\n## Escala parse_any mixed (descarte, 1 repetição)")
    print("| n | segundos | eps | µs/evento |")
    print("|---:|---:|---:|---:|")
    scale = {}
    for sn in (1000, 5000, 20000):
        recs = make_records("mixed_5fmt", sn)
        r = bench(parse_discard(recs), 1)
        scale[str(sn)] = r
        print(f"| {sn} | {r['seconds_median']:.3f} | {r['eps']:,.0f} "
              f"| {r['us_per_event']:.1f} |")
        del recs
    results["scale_mixed_discard"] = scale

    # ------------------------------------------------ memória
    mem_records = make_records("mixed_5fmt", args.mem_n)
    rss_before = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024
    gc.collect()
    tracemalloc.start()
    batch = parse_many(mem_records, source="bench")
    cur, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    rss_after = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024
    retain = {"n": len(batch.events), "tracemalloc_current_mb": cur / 1e6,
              "tracemalloc_peak_mb": peak / 1e6,
              "bytes_per_event_retained": cur / max(1, len(batch.events)),
              "rss_peak_before_mb": rss_before, "rss_peak_after_mb": rss_after}
    print(f"\nMemória retendo parse_many mixed n={retain['n']}: "
          f"tracemalloc atual {retain['tracemalloc_current_mb']:.1f} MB, "
          f"pico {retain['tracemalloc_peak_mb']:.1f} MB, "
          f"~{retain['bytes_per_event_retained']:,.0f} B/evento retido; "
          f"RSS pico (ru_maxrss) {rss_before:.0f} -> {rss_after:.0f} MB")
    del batch
    gc.collect()
    tracemalloc.start()
    ok = sum(1 for r in mem_records if parse_any(r, source="bench").event)
    cur, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    discard = {"n": ok, "tracemalloc_current_mb": cur / 1e6,
               "tracemalloc_peak_mb": peak / 1e6}
    print(f"Memória descartando parse_any mixed n={ok}: "
          f"tracemalloc atual {cur / 1e6:.2f} MB, pico {peak / 1e6:.2f} MB "
          f"(transiente por registro)")
    results["memory"] = {"retain": retain, "discard": discard}
    del mem_records, mixed

    # ------------------------------------------------ cProfile
    prof_records = make_records("mixed_5fmt", args.profile_n)
    pr = cProfile.Profile()
    pr.enable()
    for rec in prof_records:
        parse_any(rec, source="bench")
    pr.disable()
    stream = io.StringIO()
    pstats.Stats(pr, stream=stream).sort_stats("cumulative").print_stats(30)
    profile_text = stream.getvalue()
    results["cprofile_top"] = profile_text
    print(f"\n## cProfile parse_any mixed n={args.profile_n} (top 30 cumulative)\n")
    print("```")
    print("\n".join(profile_text.splitlines()[:45]))
    print("```")

    if args.json_out:
        args.json_out.write_text(json.dumps(results, indent=2, default=str),
                                 encoding="utf-8")
        print(f"\nJSON: {args.json_out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
