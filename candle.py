#!/usr/bin/env python3
"""Candle - watches things burn down. Certificate expiry monitoring (SC-12/SC-17).

Checks every certificate you tell it about and warns before they expire -
because expired certs are the most common self-inflicted PKI outage, and a
lab with ADCS, smart-card certs, and TLS everywhere has plenty of wicks lit.

Targets file (candle-targets.txt), one per line:
  pem:/etc/ssl/certs/gitlab.pem          a certificate file on disk
  tls:gitlab.lab.internal:443            a live TLS endpoint
  # comments and blank lines ignored

Thresholds: WARN at <= --warn days (default 30), CRIT at <= --crit (default 7).
Exit 0 all healthy, 1 warnings, 2 criticals/expired (cron+alert friendly).
Requires the openssl binary (everywhere) - no pip deps.
"""
from __future__ import annotations
import argparse
import os
import re
import ssl
import subprocess
import sys
import tempfile
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))


def openssl_enddate(pem_path: str) -> datetime:
    out = subprocess.run(
        ["openssl", "x509", "-enddate", "-noout", "-in", pem_path],
        capture_output=True, text=True)
    m = re.search(r"notAfter=(.+)", out.stdout)
    if not m:
        raise ValueError(out.stderr.strip() or "could not read notAfter")
    # e.g. 'Jun  9 12:00:00 2027 GMT'
    return datetime.strptime(m.group(1).strip(), "%b %d %H:%M:%S %Y %Z").replace(
        tzinfo=timezone.utc)


def fetch_tls_cert(host: str, port: int) -> str:
    """Grab a live endpoint's cert (no verification - we're reading, not trusting)."""
    pem = ssl.get_server_certificate((host, port), timeout=10)
    f = tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False)
    f.write(pem)
    f.close()
    return f.name


def check(target: str):
    """Return (target, days_left) or raise."""
    if target.startswith("pem:"):
        end = openssl_enddate(target[4:])
    elif target.startswith("tls:"):
        hostport = target[4:]
        host, _, port = hostport.rpartition(":")
        tmp = fetch_tls_cert(host, int(port))
        try:
            end = openssl_enddate(tmp)
        finally:
            os.unlink(tmp)
    else:
        raise ValueError(f"unknown target type: {target}")
    return (end - datetime.now(timezone.utc)).days


def main() -> None:
    ap = argparse.ArgumentParser(description="Candle - cert expiry watcher")
    ap.add_argument("--targets", default=os.path.join(HERE, "candle-targets.txt"))
    ap.add_argument("--warn", type=int, default=30)
    ap.add_argument("--crit", type=int, default=7)
    args = ap.parse_args()

    if not os.path.exists(args.targets):
        sys.exit(f"[candle] No targets file at {args.targets} - "
                 "copy candle-targets.example.txt")

    targets = [l.strip() for l in open(args.targets)
               if l.strip() and not l.strip().startswith("#")]
    if not targets:
        sys.exit("[candle] Targets file is empty.")

    worst = 0
    for t in targets:
        try:
            days = check(t)
        except Exception as e:  # noqa: BLE001 - report and keep checking the rest
            print(f"  ERROR  {t}  ({e})")
            worst = max(worst, 2)
            continue
        if days < 0:
            print(f"  EXPIRED  {t}  ({-days} days ago)")
            worst = max(worst, 2)
        elif days <= args.crit:
            print(f"  CRIT  {t}  ({days} days left)")
            worst = max(worst, 2)
        elif days <= args.warn:
            print(f"  WARN  {t}  ({days} days left)")
            worst = max(worst, 1)
        else:
            print(f"  OK    {t}  ({days} days left)")

    if worst == 0:
        print("[candle] All candles burning comfortably.")
    sys.exit(worst)


if __name__ == "__main__":
    main()
