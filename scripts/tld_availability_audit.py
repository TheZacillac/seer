#!/usr/bin/env python3
"""Audit seer's WHOIS availability detection across every TLD it knows.

For each unique WHOIS server in ``seer-core/src/whois/servers.rs`` this probes
a guaranteed-unregistered domain and hands every reply to seer's own
``WhoisResponse::is_available()`` (the ``whois_available`` example of
seer-core, built once with cargo), so the verdict is the one the code ships,
not a copy of it.

Each server is bucketed as:

* **OK**   - the registry's "available" wording is recognized (high-confidence
  WHOIS detection).
* **MISS** - the server responded but no pattern matched. These fall back to
  the medium-confidence DNS-NXDOMAIN net today; a new pattern would upgrade
  them to high-confidence WHOIS.
* **ERR**  - the WHOIS server was unreachable/blocked (the DNS net is the only
  path for these).

Results are cross-referenced against the IANA RDAP bootstrap: an RDAP-enabled
TLD is already covered by seer's authoritative RDAP-404 path, so the
actionable gaps are the **no-RDAP** TLDs that show up as MISS.

This is a network-heavy, occasional maintenance audit (one WHOIS query each to
~1,100 distinct registry servers) and is intentionally **not** part of CI. Run
it when registries change their WHOIS responses to find new "not found"
wordings worth adding to ``AVAILABILITY_PATTERNS`` (verify any candidate is
unique to not-found bodies — there's a guard test in ``parser.rs``).

Usage::

    python3 scripts/tld_availability_audit.py [--workers N] [--timeout S]
                                              [--probe-label LABEL]
                                              [--out FILE] [--limit N]

    python3 scripts/tld_availability_audit.py --self-test

Standard library only; needs cargo to build the verdict helper.
"""
from __future__ import annotations

import argparse
import collections
import concurrent.futures
import json
import re
import socket
import subprocess
import sys
import urllib.request
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SERVERS_RS = REPO_ROOT / "seer-core" / "src" / "whois" / "servers.rs"
RDAP_BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"


def seer_verdicts(replies: list[tuple[str, str, str]]) -> list[bool]:
    """seer's availability verdict for each ``(domain, server, raw)`` reply,
    from seer-core's ``whois_available`` example."""
    if not replies:
        return []
    lines = "".join(
        json.dumps({"domain": d, "server": s, "raw": r}) + "\n" for d, s, r in replies
    )
    out = subprocess.run(
        ["cargo", "run", "-q", "--release", "-p", "seer-core", "--example", "whois_available"],
        cwd=REPO_ROOT, input=lines, capture_output=True, text=True, check=True,
    ).stdout.split()
    if len(out) != len(replies):
        sys.exit(f"whois_available answered {len(out)} verdicts for {len(replies)} replies")
    return [v == "true" for v in out]


def self_test() -> int:
    """Replies seer detects that a line-skipping copy of its rules missed."""
    cases = [
        ("x.fr", "whois.nic.fr", "%% This is the AFNIC Whois server.\n%%\n%% NOT FOUND\n", True),
        ("x.nl", "whois.domain-registry.nl", "x.nl is free\n", True),
        ("x.nl", "whois.domain-registry.nl", "Registration is free of charge for members.\n", False),
    ]
    got = seer_verdicts([(d, s, r) for d, s, r, _ in cases])
    bad = [c[:3] for c, v in zip(cases, got) if v != c[3]]
    for case in bad:
        print(f"FAIL: {case!r}", file=sys.stderr)
    print("self-test:", "FAIL" if bad else "ok")
    return 1 if bad else 0


def parse_whois_servers(servers_rs: Path) -> dict[str, str]:
    """Rebuild the tld -> whois-server map from servers.rs's tables:
    NIC_TLDS (served at whois.nic.<tld>) and HOSTED_TLDS ((host, tlds) rows).
    IDN U-label aliases are skipped; they share their A-label's server."""
    text = servers_rs.read_text(encoding="utf-8")
    nic = re.search(r'const NIC_TLDS: &str = "(.*?)";', text, re.DOTALL)
    hosted = re.search(r"const HOSTED_TLDS: [^=]*= &\[(.*?)\];", text, re.DOTALL)
    if not nic or not hosted:
        sys.exit(f"could not find the WHOIS server tables in {servers_rs}")
    servers = {tld: f"whois.nic.{tld}" for tld in nic.group(1).split()}
    for host, tlds in re.findall(r'\(\s*"([^"]+)",\s*"([^"]*)"', hosted.group(1)):
        servers.update(dict.fromkeys(tlds.split(), host))
    return servers


def load_rdap_tlds() -> set[str] | None:
    """Set of TLDs with an RDAP server per the IANA bootstrap, or None if the
    bootstrap can't be fetched (the audit still runs, just without the
    RDAP-coverage cross-reference)."""
    try:
        with urllib.request.urlopen(RDAP_BOOTSTRAP_URL, timeout=20) as resp:
            data = json.load(resp)
    except Exception as exc:  # noqa: BLE001 - best-effort enrichment
        print(f"WARN: could not load RDAP bootstrap ({exc}); "
              "RDAP coverage will show as 'unknown'", file=sys.stderr)
        return None
    tlds: set[str] = set()
    for service in data.get("services", []):
        if service and isinstance(service[0], list):
            tlds.update(t.lower() for t in service[0])
    return tlds


def first_lines(raw: str, n: int = 2) -> str:
    out = []
    for line in raw.splitlines():
        stripped = line.strip()
        if stripped and not stripped.startswith(("%", "#")):
            out.append(stripped[:88])
            if len(out) >= n:
                break
    return " | ".join(out)


def whois_query(server: str, query: str, timeout: float) -> str:
    sock = socket.create_connection((server, 43), timeout=timeout)
    try:
        sock.sendall((query + "\r\n").encode())
        data = b""
        while len(data) < 16384:
            chunk = sock.recv(4096)
            if not chunk:
                break
            data += chunk
        return data.decode("utf-8", "replace")
    finally:
        sock.close()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--workers", type=int, default=60, help="concurrent probes (default 60)")
    ap.add_argument("--timeout", type=float, default=6.0, help="per-server timeout seconds (default 6)")
    ap.add_argument("--probe-label", default="seerprobe-x7q2z9k4",
                    help="second-level label of the unregistered probe domain")
    ap.add_argument("--out", type=Path, default=None,
                    help="write the full per-server TSV to this path")
    ap.add_argument("--limit", type=int, default=None,
                    help="only probe the first N servers (for a quick smoke run)")
    ap.add_argument("--self-test", action="store_true",
                    help="check the verdict helper on known replies and exit")
    args = ap.parse_args()
    if args.self_test:
        return self_test()

    tld_server = parse_whois_servers(SERVERS_RS)
    server_tlds: dict[str, list[str]] = collections.defaultdict(list)
    for tld, server in tld_server.items():
        server_tlds[server].append(tld)
    rdap_tlds = load_rdap_tlds()

    servers = list(server_tlds.keys())
    if args.limit:
        servers = servers[: args.limit]

    print(f"TLDs in WHOIS_SERVERS: {len(tld_server)} | unique servers: {len(server_tlds)}"
          f"{f' (probing {len(servers)})' if args.limit else ''} | "
          f"RDAP-enabled TLDs: {len(rdap_tlds) if rdap_tlds is not None else 'unknown'}")

    def no_rdap_count(server: str) -> int | None:
        if rdap_tlds is None:
            return None
        return sum(1 for t in server_tlds[server] if t not in rdap_tlds)

    def probe(server: str) -> dict:
        tld = min(server_tlds[server], key=len)  # short representative TLD
        domain = f"{args.probe_label}.{tld}"
        try:
            raw = whois_query(server, domain, args.timeout)
        except Exception as exc:  # noqa: BLE001 - record, don't crash the sweep
            return dict(server=server, tld=tld, status="ERR", detail=type(exc).__name__, line="")
        return dict(server=server, tld=tld, domain=domain, raw=raw, detail="",
                    line=first_lines(raw))

    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as pool:
        rows = list(pool.map(probe, servers))
    answered = [r for r in rows if "raw" in r]
    verdicts = seer_verdicts([(r["domain"], r["server"], r.pop("raw")) for r in answered])
    for r, available in zip(answered, verdicts):
        r["status"] = "OK" if available else "MISS"

    ok = [r for r in rows if r["status"] == "OK"]
    miss = [r for r in rows if r["status"] == "MISS"]
    err = [r for r in rows if r["status"] == "ERR"]
    tld_total = lambda rs: sum(len(server_tlds[r["server"]]) for r in rs)  # noqa: E731

    print("\n=== SERVER RESULTS ===")
    print(f"  OK   (wording recognized)  : {len(ok):4} servers ({tld_total(ok)} TLDs)")
    print(f"  MISS (not recognized)      : {len(miss):4} servers ({tld_total(miss)} TLDs)")
    print(f"  ERR  (blocked/unreachable) : {len(err):4} servers ({tld_total(err)} TLDs)")

    def priority(r: dict) -> int:
        n = no_rdap_count(r["server"])
        return -(n if n is not None else len(server_tlds[r["server"]]))

    print("\n=== TOP 'MISS' SERVERS BY NO-RDAP TLDs AFFECTED (high priority) ===")
    print(f"{'server':34} {'#tld':>4} {'#noRDAP':>7}  first-lines")
    for r in sorted(miss, key=priority)[:40]:
        print(f'{r["server"]:34} {len(server_tlds[r["server"]]):4} '
              f'{str(no_rdap_count(r["server"])):>7}  {r["line"][:78]}')

    print("\n=== 'MISS' first-line wording buckets (candidates for new patterns) ===")
    buckets: collections.Counter = collections.Counter()
    for r in miss:
        key = r["line"].split(" | ")[0][:48].lower()
        buckets[key] += len(server_tlds[r["server"]])
    for line, count in buckets.most_common(25):
        print(f"  {count:4} TLDs  {line!r}")

    print("\n=== ERR (blocked/unreachable) buckets ===")
    for detail, count in collections.Counter(r["detail"] for r in err).most_common():
        print(f"  {count:4} servers  {detail}")

    if args.out:
        with args.out.open("w", encoding="utf-8") as fh:
            fh.write("status\tdetail\tserver\trep_tld\tn_tlds\tn_tlds_no_rdap\tfirst_lines\n")
            for r in sorted(rows, key=lambda r: (r["status"], r["server"])):
                fh.write(f'{r["status"]}\t{r["detail"]}\t{r["server"]}\t{r["tld"]}\t'
                         f'{len(server_tlds[r["server"]])}\t{no_rdap_count(r["server"])}\t'
                         f'{r["line"]}\n')
        print(f"\nFull per-server detail written to {args.out}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
