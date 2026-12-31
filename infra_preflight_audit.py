#!/usr/bin/env python3
"""Zero-dependency CMDB & Infrastructure Pre-Flight Audit Toolkit (CSV + JSON + CLI)."""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import html
import json
import socket
import ssl
import time
from pathlib import Path
from typing import Any


def parse_bool(value: Any, default: bool | None = None) -> bool | None:
    if value is None or value == "":
        return default
    if isinstance(value, bool):
        return value
    s = str(value).strip().lower()
    if s in {"1", "true", "yes", "y", "on"}:
        return True
    if s in {"0", "false", "no", "n", "off"}:
        return False
    return default


def parse_ports(value: Any, default: list[int]) -> list[int]:
    if value is None or value == "":
        return default
    if isinstance(value, int):
        return [value]
    if isinstance(value, list):
        ports = [int(str(p).strip()) for p in value if str(p).strip().isdigit()]
        return ports or default
    raw = str(value).replace(";", ",").replace("|", ",")
    ports: list[int] = []
    for part in raw.split(","):
        token = part.strip()
        if token.isdigit():
            port = int(token)
            if 1 <= port <= 65535:
                ports.append(port)
    return ports or default


def normalize_target(raw: Any, defaults: dict[str, Any]) -> dict[str, Any] | None:
    if isinstance(raw, str):
        host = raw.strip()
        if not host:
            return None
        ports = list(defaults["ports"])
        ssl_pref = parse_bool(defaults.get("check_ssl"), None)
        check_ssl = (443 in ports) if ssl_pref is None else ssl_pref
        return {
            "name": host,
            "host": host,
            "ports": ports,
            "check_ssl": check_ssl,
            "ci_class": defaults["ci_class"],
        }

    if not isinstance(raw, dict):
        return None

    lowered = {str(k).strip().lower(): v for k, v in raw.items()}
    host = ""
    for key in ("host", "ip", "hostname", "fqdn", "target", "address", "name"):
        val = lowered.get(key)
        if val is not None and str(val).strip():
            host = str(val).strip()
            break
    if not host:
        return None

    name_val = lowered.get("name") or lowered.get("label") or host
    name = str(name_val).strip() or host

    ports_raw = lowered.get("ports") if "ports" in lowered else lowered.get("port")
    ports = parse_ports(ports_raw, list(defaults["ports"]))

    ssl_raw = (
        lowered.get("check_ssl")
        if "check_ssl" in lowered
        else lowered.get("ssl", lowered.get("tls", defaults.get("check_ssl")))
    )
    ssl_pref = parse_bool(ssl_raw, None)
    check_ssl = (443 in ports) if ssl_pref is None else ssl_pref

    ci_class = str(
        lowered.get("ci_class") or lowered.get("class") or lowered.get("cmdb_class") or defaults["ci_class"]
    ).strip() or defaults["ci_class"]

    return {
        "name": name,
        "host": host,
        "ports": ports,
        "check_ssl": check_ssl,
        "ci_class": ci_class,
    }


def load_targets(config_path: Path, defaults: dict[str, Any]) -> tuple[list[dict[str, Any]], float, int]:
    timeout = float(defaults["timeout_seconds"])
    warn_days = int(defaults["ssl_warn_days"])
    suffix = config_path.suffix.lower()

    if suffix == ".csv":
        targets: list[dict[str, Any]] = []
        with config_path.open("r", encoding="utf-8-sig", newline="") as f:
            reader = csv.DictReader(f)
            for row in reader:
                cleaned = { (k or "").strip().lower(): (v or "").strip() for k, v in row.items() }
                if not any(cleaned.values()):
                    continue
                item = normalize_target(cleaned, defaults)
                if item:
                    targets.append(item)
        return targets, timeout, warn_days

    data = json.loads(config_path.read_text(encoding="utf-8"))
    if isinstance(data, list):
        raw_targets = data
    elif isinstance(data, dict):
        timeout = float(data.get("timeout_seconds", timeout))
        warn_days = int(data.get("ssl_warn_days", warn_days))
        raw_targets = data.get("targets", data.get("hosts", []))
    else:
        raw_targets = []

    targets = []
    for raw in raw_targets:
        item = normalize_target(raw, defaults)
        if item:
            targets.append(item)
    return targets, timeout, warn_days


def resolve_dns(host: str, timeout: float) -> tuple[bool, str]:
    old_timeout = socket.getdefaulttimeout()
    socket.setdefaulttimeout(timeout)
    try:
        infos = socket.getaddrinfo(host, None)
        ips = sorted({info[4][0] for info in infos if info and info[4]})
        if not ips:
            return False, "No IP returned"
        return True, ", ".join(ips[:3])
    except socket.gaierror as exc:
        return False, f"DNS error: {exc}"
    finally:
        socket.setdefaulttimeout(old_timeout)


def check_tcp_port(host: str, port: int, timeout: float) -> tuple[bool, float | None, str]:
    start = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            elapsed_ms = round((time.perf_counter() - start) * 1000, 1)
            return True, elapsed_ms, "OPEN"
    except TimeoutError:
        return False, None, "TIMEOUT"
    except OSError as exc:
        return False, None, f"CLOSED/ERR ({exc})"


def check_ssl_expiry(host: str, port: int, timeout: float, warn_days: int) -> tuple[str, str]:
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
    except ssl.SSLCertVerificationError as exc:
        return "FAIL", f"Cert verify failed: {exc.reason}"
    except Exception as exc:
        return "WARN", f"SSL check skipped/failed: {exc}"

    not_after = cert.get("notAfter") if cert else None
    if not not_after:
        return "WARN", "No expiry field"

    expiry = dt.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=dt.timezone.utc)
    days_left = (expiry - dt.datetime.now(dt.timezone.utc)).days

    if days_left < 0:
        return "FAIL", f"Expired {abs(days_left)}d ago ({expiry.date()})"
    if days_left <= warn_days:
        return "WARN", f"Expires in {days_left}d ({expiry.date()})"
    return "PASS", f"Valid ({days_left}d left, {expiry.date()})"


def run_audit(targets: list[dict[str, Any]], timeout: float, warn_days: int) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    timestamp = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")

    for t in targets:
        host = t["host"]
        name = t["name"]
        ports = t["ports"]
        check_ssl = t["check_ssl"]
        ci_class = t["ci_class"]

        dns_ok, dns_detail = resolve_dns(host, timeout)
        if not dns_ok:
            for port in ports:
                rows.append(
                    {
                        "timestamp_utc": timestamp,
                        "target_name": name,
                        "host": host,
                        "ci_class": ci_class,
                        "port": port,
                        "dns_status": "FAIL",
                        "tcp_status": "SKIP",
                        "latency_ms": "",
                        "ssl_status": "SKIP",
                        "overall_status": "FAIL",
                        "details": dns_detail,
                    }
                )
            continue

        ssl_status, ssl_detail = ("SKIP", "SSL disabled")
        if check_ssl:
            ssl_port = 443 if 443 in ports else ports[0]
            ssl_status, ssl_detail = check_ssl_expiry(host, ssl_port, timeout, warn_days)

        for port in ports:
            tcp_ok, latency_ms, tcp_detail = check_tcp_port(host, port, timeout)
            tcp_status = "PASS" if tcp_ok else "FAIL"
            ssl_applies = check_ssl and port == (443 if 443 in ports else ports[0])

            if not tcp_ok or (ssl_applies and ssl_status == "FAIL"):
                overall = "FAIL"
            elif ssl_applies and ssl_status == "WARN":
                overall = "WARN"
            else:
                overall = "PASS"

            details = [f"DNS={dns_detail}", f"TCP={tcp_detail}"]
            if ssl_applies:
                details.append(f"SSL={ssl_detail}")

            rows.append(
                {
                    "timestamp_utc": timestamp,
                    "target_name": name,
                    "host": host,
                    "ci_class": ci_class,
                    "port": port,
                    "dns_status": "PASS",
                    "tcp_status": tcp_status,
                    "latency_ms": "" if latency_ms is None else latency_ms,
                    "ssl_status": ssl_status if ssl_applies else "N/A",
                    "overall_status": overall,
                    "details": " | ".join(details),
                }
            )

    return rows


def write_csv(rows: list[dict[str, Any]], out_path: Path) -> None:
    fieldnames = [
        "timestamp_utc", "target_name", "host", "ci_class", "port",
        "dns_status", "tcp_status", "latency_ms", "ssl_status", "overall_status", "details",
    ]
    with out_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)


def write_html(rows: list[dict[str, Any]], out_path: Path) -> None:
    total = len(rows)
    passed = sum(1 for r in rows if r["overall_status"] == "PASS")
    warned = sum(1 for r in rows if r["overall_status"] == "WARN")
    failed = sum(1 for r in rows if r["overall_status"] == "FAIL")
    colors = {"PASS": "#16a34a", "WARN": "#d97706", "FAIL": "#dc2626"}

    body_rows = []
    for r in rows:
        st = r["overall_status"]
        col = colors.get(st, "#475569")
        badge = f'<span style="background:{col};color:#fff;padding:2px 8px;border-radius:999px;font-size:12px;font-weight:600;">{html.escape(st)}</span>'
        cells = [r["target_name"], r["host"], r["ci_class"], str(r["port"]), str(r["latency_ms"]), r["ssl_status"], r["details"]]
        body_rows.append("<tr><td>" + badge + "</td>" + "".join(f"<td>{html.escape(c)}</td>" for c in cells) + "</tr>")

    doc = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>CMDB Pre-Flight Audit Report</title>
  <style>
    body {{ font-family: system-ui, sans-serif; margin: 24px; background: #f8fafc; color: #0f172a; }}
    .cards {{ display: flex; gap: 12px; margin-bottom: 20px; }}
    .card {{ background: #fff; border: 1px solid #e2e8f0; border-radius: 10px; padding: 14px 18px; min-width: 110px; }}
    .num {{ font-size: 24px; font-weight: 700; }}
    table {{ width: 100%; border-collapse: collapse; background: #fff; border-radius: 10px; overflow: hidden; }}
    th, td {{ padding: 10px 12px; border-bottom: 1px solid #e2e8f0; text-align: left; font-size: 13px; }}
    th {{ background: #0f172a; color: #fff; }}
  </style>
</head>
<body>
  <h1>CMDB &amp; Infrastructure Pre-Flight Audit Report</h1>
  <div class="cards">
    <div class="card"><div>Total</div><div class="num">{total}</div></div>
    <div class="card"><div>Passed</div><div class="num" style="color:#16a34a;">{passed}</div></div>
    <div class="card"><div>Warnings</div><div class="num" style="color:#d97706;">{warned}</div></div>
    <div class="card"><div>Failed</div><div class="num" style="color:#dc2626;">{failed}</div></div>
  </div>
  <table>
    <thead><tr><th>Status</th><th>Target</th><th>Host</th><th>CI Class</th><th>Port</th><th>Latency (ms)</th><th>SSL</th><th>Details</th></tr></thead>
    <tbody>{"".join(body_rows)}</tbody>
  </table>
</body>
</html>
"""
    out_path.write_text(doc, encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description="CMDB & Infrastructure Pre-Flight Audit")
    parser.add_argument("input_file", nargs="?", help="Optional targets.csv or targets.json")
    parser.add_argument("--hosts", nargs="+", help="Quick hosts/IPs without a file")
    parser.add_argument("--ports", default="443", help="Default ports (e.g. 22,443)")
    parser.add_argument("--timeout", type=float, default=3.0, help="Socket timeout in seconds")
    parser.add_argument("--warn-days", type=int, default=30, help="SSL warning threshold in days")
    parser.add_argument("--ci-class", default="cmdb_ci_server", help="Default CMDB CI class")
    parser.add_argument("--ssl", dest="ssl_mode", choices=["auto", "on", "off"], default="auto")
    args = parser.parse_args()

    ssl_default = None if args.ssl_mode == "auto" else (args.ssl_mode == "on")
    defaults = {
        "ports": parse_ports(args.ports, [443]),
        "timeout_seconds": args.timeout,
        "ssl_warn_days": args.warn_days,
        "ci_class": args.ci_class,
        "check_ssl": ssl_default,
    }

    targets: list[dict[str, Any]] = []
    timeout = args.timeout
    warn_days = args.warn_days

    if args.input_file:
        path = Path(args.input_file)
        if not path.exists():
            print(f"Input file not found: {path}")
            return 1
        targets, timeout, warn_days = load_targets(path, defaults)
    elif args.hosts:
        for h in args.hosts:
            item = normalize_target(h, defaults)
            if item:
                targets.append(item)
    else:
        for candidate in (Path("targets.csv"), Path("targets.json")):
            if candidate.exists():
                targets, timeout, warn_days = load_targets(candidate, defaults)
                break

    if not targets:
        print("No targets provided. Pass targets.csv, targets.json, or --hosts 1.1.1.1 8.8.8.8")
        return 1

    rows = run_audit(targets, timeout, warn_days)
    write_csv(rows, Path("audit_results.csv"))
    write_html(rows, Path("audit_report.html"))

    counts = {"PASS": 0, "WARN": 0, "FAIL": 0}
    for r in rows:
        counts[r["overall_status"]] = counts.get(r["overall_status"], 0) + 1
    print(f"Done: {len(rows)} checks | PASS={counts['PASS']} WARN={counts['WARN']} FAIL={counts['FAIL']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())