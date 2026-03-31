#!/usr/bin/env python3
"""
router_audit.py
===============
Router Configuration Compliance Auditor
Checks routers against CIS Benchmark rules and custom policies,
generates JSON + HTML audit reports.

Usage:
    python router_audit.py --host 192.168.1.1 --vendor cisco_ios
    python router_audit.py --inventory routers.yaml --report-format html

Author: Network Automation Portfolio
"""

import argparse
import json
import logging
import re
import sys
import time
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

import yaml

try:
    from netmiko import ConnectHandler
except ImportError:
    print("[ERROR] netmiko not installed. Run: pip install netmiko")
    sys.exit(1)

log = logging.getLogger("router_audit")
logging.basicConfig(level=logging.INFO,
                    format="%(asctime)s [%(levelname)s] %(message)s",
                    handlers=[logging.StreamHandler()])


# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------
PASS   = "PASS"
FAIL   = "FAIL"
WARN   = "WARN"
SKIP   = "SKIP"

SEVERITY_CRITICAL = "CRITICAL"
SEVERITY_HIGH     = "HIGH"
SEVERITY_MEDIUM   = "MEDIUM"
SEVERITY_LOW      = "LOW"


@dataclass
class CheckResult:
    check_id: str
    title: str
    severity: str
    status: str          # PASS / FAIL / WARN / SKIP
    detail: str = ""
    evidence: str = ""


@dataclass
class DeviceAuditReport:
    host: str
    vendor: str
    timestamp: str
    checks: list[CheckResult] = field(default_factory=list)

    @property
    def passed(self):  return sum(1 for c in self.checks if c.status == PASS)
    @property
    def failed(self):  return sum(1 for c in self.checks if c.status == FAIL)
    @property
    def warned(self):  return sum(1 for c in self.checks if c.status == WARN)

    @property
    def score(self) -> float:
        total = self.passed + self.failed
        return round(self.passed / total * 100, 1) if total else 0.0

    @property
    def critical_failures(self):
        return [c for c in self.checks if c.status == FAIL and c.severity == SEVERITY_CRITICAL]


# ---------------------------------------------------------------------------
# Audit checks (Cisco IOS focused; extendable to other vendors)
# ---------------------------------------------------------------------------
Check = Callable[[str], CheckResult]   # type alias: config_text -> CheckResult


def _check(check_id, title, severity):
    """Decorator factory for audit check functions."""
    def decorator(fn):
        def wrapper(config: str) -> CheckResult:
            try:
                return fn(config, check_id, title, severity)
            except Exception as exc:
                return CheckResult(check_id, title, severity, SKIP,
                                   detail=f"Check threw exception: {exc}")
        wrapper.check_id  = check_id
        wrapper.title     = title
        wrapper.severity  = severity
        return wrapper
    return decorator


@_check("AUTH-001", "SSH version 2 enforced", SEVERITY_CRITICAL)
def check_ssh_v2(config, cid, title, sev):
    if re.search(r"ip ssh version 2", config):
        return CheckResult(cid, title, sev, PASS, "SSHv2 is configured")
    return CheckResult(cid, title, sev, FAIL,
                       "SSHv1 or no SSH version set — allows downgrade attacks")


@_check("AUTH-002", "Telnet disabled on all VTY lines", SEVERITY_CRITICAL)
def check_no_telnet(config, cid, title, sev):
    # Look for any VTY line that allows telnet
    telnet_lines = re.findall(r"line vty.*?\n(?:.*\n)*?.*transport input.*telnet", config)
    if telnet_lines:
        return CheckResult(cid, title, sev, FAIL,
                           "Telnet transport found on VTY lines",
                           evidence=str(telnet_lines))
    return CheckResult(cid, title, sev, PASS, "No Telnet transport on VTY lines")


@_check("AUTH-003", "Password encryption service enabled", SEVERITY_HIGH)
def check_password_encryption(config, cid, title, sev):
    if "service password-encryption" in config:
        return CheckResult(cid, title, sev, PASS)
    return CheckResult(cid, title, sev, FAIL,
                       "Passwords stored in plain text in running config")


@_check("AUTH-004", "Enable secret (not enable password) used", SEVERITY_HIGH)
def check_enable_secret(config, cid, title, sev):
    if re.search(r"enable secret", config):
        return CheckResult(cid, title, sev, PASS, "enable secret is configured")
    if re.search(r"enable password", config):
        return CheckResult(cid, title, sev, FAIL,
                           "enable password (MD5-crackable) found instead of enable secret")
    return CheckResult(cid, title, sev, WARN, "No enable secret or password found")


@_check("NET-001", "IP source routing disabled", SEVERITY_HIGH)
def check_no_source_route(config, cid, title, sev):
    if "no ip source-route" in config:
        return CheckResult(cid, title, sev, PASS)
    return CheckResult(cid, title, sev, FAIL,
                       "ip source-route allows attackers to bypass routing/ACLs")


@_check("NET-002", "CDP disabled globally", SEVERITY_MEDIUM)
def check_no_cdp(config, cid, title, sev):
    if "no cdp run" in config:
        return CheckResult(cid, title, sev, PASS)
    return CheckResult(cid, title, sev, WARN,
                       "CDP is running — leaks device info to adjacent devices")


@_check("NET-003", "Proxy ARP disabled on external interfaces", SEVERITY_MEDIUM)
def check_no_proxy_arp(config, cid, title, sev):
    proxy_matches = re.findall(r"interface\s+(\S+).*?(?!no )ip proxy-arp",
                                config, re.DOTALL)
    if not proxy_matches:
        return CheckResult(cid, title, sev, PASS)
    return CheckResult(cid, title, sev, WARN,
                       "Proxy ARP enabled on some interfaces",
                       evidence=str(proxy_matches))


@_check("LOG-001", "Logging to syslog server configured", SEVERITY_MEDIUM)
def check_logging(config, cid, title, sev):
    if re.search(r"logging\s+\d+\.\d+\.\d+\.\d+", config):
        return CheckResult(cid, title, sev, PASS, "Remote syslog server configured")
    return CheckResult(cid, title, sev, WARN,
                       "No remote syslog server — logs lost on reboot")


@_check("LOG-002", "Buffered logging enabled", SEVERITY_LOW)
def check_buffered_logging(config, cid, title, sev):
    if re.search(r"logging buffered \d+", config):
        return CheckResult(cid, title, sev, PASS)
    return CheckResult(cid, title, sev, FAIL, "Logging buffer not configured")


@_check("SNMP-001", "Default SNMP community strings absent", SEVERITY_CRITICAL)
def check_snmp_defaults(config, cid, title, sev):
    defaults = ["public", "private", "cisco"]
    found = [c for c in defaults if re.search(rf"snmp-server community {c}\b", config, re.I)]
    if found:
        return CheckResult(cid, title, sev, FAIL,
                           f"Default SNMP communities present: {found}")
    return CheckResult(cid, title, sev, PASS, "No default SNMP community strings found")


@_check("SNMP-002", "SNMPv3 used instead of v1/v2c", SEVERITY_HIGH)
def check_snmpv3(config, cid, title, sev):
    if re.search(r"snmp-server group .+ v3", config):
        return CheckResult(cid, title, sev, PASS, "SNMPv3 group configured")
    if re.search(r"snmp-server community", config):
        return CheckResult(cid, title, sev, FAIL,
                           "SNMPv1/v2c community strings in use — unencrypted/unauthenticated")
    return CheckResult(cid, title, sev, WARN, "SNMP not configured (verify intended)")


@_check("NTP-001", "NTP server configured", SEVERITY_MEDIUM)
def check_ntp(config, cid, title, sev):
    if re.search(r"ntp server\s+\S+", config):
        return CheckResult(cid, title, sev, PASS)
    return CheckResult(cid, title, sev, WARN,
                       "No NTP server — clock drift affects log correlation and certs")


@_check("HTTP-001", "HTTP server disabled", SEVERITY_HIGH)
def check_no_http(config, cid, title, sev):
    if "no ip http server" in config and "no ip http secure-server" in config:
        return CheckResult(cid, title, sev, PASS)
    active = []
    if "no ip http server" not in config: active.append("HTTP")
    if "no ip http secure-server" not in config: active.append("HTTPS")
    return CheckResult(cid, title, sev, FAIL,
                       f"Web server(s) active: {active} — expands attack surface")


@_check("AAA-001", "AAA new-model enabled", SEVERITY_HIGH)
def check_aaa(config, cid, title, sev):
    if "aaa new-model" in config:
        return CheckResult(cid, title, sev, PASS)
    return CheckResult(cid, title, sev, FAIL,
                       "Legacy AAA — local line passwords with no centralized control")


# Registry of all checks
CISCO_CHECKS: list[Check] = [
    check_ssh_v2, check_no_telnet, check_password_encryption, check_enable_secret,
    check_no_source_route, check_no_cdp, check_no_proxy_arp,
    check_logging, check_buffered_logging,
    check_snmp_defaults, check_snmpv3,
    check_ntp, check_no_http, check_aaa,
]


# ---------------------------------------------------------------------------
# Audit engine
# ---------------------------------------------------------------------------
def fetch_config(host: str, username: str, password: str,
                 vendor: str = "cisco_ios", secret: str = "") -> str:
    """SSH into device and pull running-config."""
    log.info("Fetching config from %s", host)
    conn_dict = {
        "device_type": vendor,
        "host": host,
        "username": username,
        "password": password,
    }
    if secret:
        conn_dict["secret"] = secret
    conn = ConnectHandler(**conn_dict)
    if secret:
        conn.enable()
    cfg = conn.send_command("show running-config")
    conn.disconnect()
    return cfg


def audit_config(config: str, host: str, vendor: str = "cisco_ios") -> DeviceAuditReport:
    """Run all applicable checks against a config string."""
    checks_map = {
        "cisco_ios":  CISCO_CHECKS,
        "cisco_xe":   CISCO_CHECKS,
    }
    checks = checks_map.get(vendor, CISCO_CHECKS)
    ts = datetime.now(timezone.utc).isoformat()
    report = DeviceAuditReport(host=host, vendor=vendor, timestamp=ts)
    for check in checks:
        result = check(config)
        report.checks.append(result)
        icon = {"PASS": "✓", "FAIL": "✗", "WARN": "⚠", "SKIP": "-"}.get(result.status, "?")
        log.info("  %s [%s] %s", icon, result.check_id, result.title)
    return report


# ---------------------------------------------------------------------------
# Report rendering
# ---------------------------------------------------------------------------
def render_json(reports: list[DeviceAuditReport], outfile: str) -> None:
    data = [asdict(r) for r in reports]
    Path(outfile).write_text(json.dumps(data, indent=2))
    log.info("JSON report: %s", outfile)


def render_html(reports: list[DeviceAuditReport], outfile: str) -> None:
    severity_color = {
        SEVERITY_CRITICAL: "#ef4444",
        SEVERITY_HIGH:     "#f97316",
        SEVERITY_MEDIUM:   "#eab308",
        SEVERITY_LOW:      "#22c55e",
    }
    status_icon = {PASS: "✓", FAIL: "✗", WARN: "⚠", SKIP: "–"}
    status_color = {PASS: "#22c55e", FAIL: "#ef4444", WARN: "#f59e0b", SKIP: "#6b7280"}

    rows = ""
    for rpt in reports:
        for c in rpt.checks:
            rows += f"""
            <tr>
              <td>{rpt.host}</td>
              <td>{c.check_id}</td>
              <td>{c.title}</td>
              <td style="color:{severity_color.get(c.severity,'#fff')}">{c.severity}</td>
              <td style="color:{status_color.get(c.status,'#fff')};font-weight:700">
                {status_icon.get(c.status,'')} {c.status}
              </td>
              <td>{c.detail}</td>
            </tr>"""

    summary = ""
    for rpt in reports:
        score_color = "#22c55e" if rpt.score >= 80 else "#f97316" if rpt.score >= 60 else "#ef4444"
        summary += f"""
        <div class="device-card">
          <h3>{rpt.host}</h3>
          <p>Score: <span style="color:{score_color};font-size:1.5rem;font-weight:800">{rpt.score}%</span></p>
          <p>✓ {rpt.passed} passed &nbsp;|&nbsp; ✗ {rpt.failed} failed &nbsp;|&nbsp; ⚠ {rpt.warned} warnings</p>
          <p style="font-size:.8rem;color:#666">{rpt.timestamp}</p>
        </div>"""

    html = f"""<!DOCTYPE html>
<html lang="en">
<head><meta charset="UTF-8"><title>Router Audit Report</title>
<style>
  body{{font-family:monospace;background:#0f172a;color:#e2e8f0;margin:0;padding:2rem}}
  h1{{color:#38bdf8}} h2{{color:#94a3b8;border-bottom:1px solid #334155;padding-bottom:.5rem}}
  .summary{{display:flex;gap:1rem;flex-wrap:wrap;margin-bottom:2rem}}
  .device-card{{background:#1e293b;border:1px solid #334155;border-radius:8px;padding:1rem;min-width:200px}}
  table{{width:100%;border-collapse:collapse;font-size:.85rem}}
  th{{background:#1e293b;color:#94a3b8;padding:.6rem;text-align:left;border-bottom:2px solid #334155}}
  td{{padding:.5rem .6rem;border-bottom:1px solid #1e293b}}
  tr:hover td{{background:#1e293b}}
</style></head>
<body>
<h1>🛡 Router Compliance Audit Report</h1>
<p>Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S UTC')}</p>
<h2>Device Summary</h2>
<div class="summary">{summary}</div>
<h2>Detailed Findings</h2>
<table>
<thead><tr><th>Host</th><th>ID</th><th>Check</th><th>Severity</th><th>Status</th><th>Detail</th></tr></thead>
<tbody>{rows}</tbody>
</table>
</body></html>"""
    Path(outfile).write_text(html)
    log.info("HTML report: %s", outfile)


def render_txt(reports: list[DeviceAuditReport]) -> None:
    for rpt in reports:
        print(f"\n{'='*70}")
        print(f"  HOST: {rpt.host}  |  SCORE: {rpt.score}%  |  {rpt.timestamp}")
        print(f"  PASS:{rpt.passed}  FAIL:{rpt.failed}  WARN:{rpt.warned}")
        print(f"{'='*70}")
        for c in rpt.checks:
            icon = {"PASS":"✓","FAIL":"✗","WARN":"⚠","SKIP":"-"}.get(c.status,"?")
            print(f"  {icon} [{c.check_id}] {c.title}")
            if c.status != PASS and c.detail:
                print(f"       → {c.detail}")
        if rpt.critical_failures:
            print(f"\n  ⚡ CRITICAL: {len(rpt.critical_failures)} critical failure(s) require immediate attention!")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def main():
    parser = argparse.ArgumentParser(description="Router Compliance Auditor")
    parser.add_argument("--host",          help="Single device IP")
    parser.add_argument("--username",      default="admin")
    parser.add_argument("--password",      default="")
    parser.add_argument("--vendor",        default="cisco_ios")
    parser.add_argument("--inventory",     help="YAML inventory file")
    parser.add_argument("--config-file",   help="Audit from local config file instead of live device")
    parser.add_argument("--report-format", choices=["txt", "json", "html", "all"], default="txt")
    parser.add_argument("--output-dir",    default="./audit_reports")
    args = parser.parse_args()

    import os
    password = args.password or os.getenv("ROUTER_PASS", "")
    Path(args.output_dir).mkdir(parents=True, exist_ok=True)

    reports: list[DeviceAuditReport] = []

    if args.config_file:
        # Audit from local file (demo/offline mode)
        cfg = Path(args.config_file).read_text()
        host = args.host or Path(args.config_file).stem
        reports.append(audit_config(cfg, host, args.vendor))
    elif args.host:
        cfg = fetch_config(args.host, args.username, password, args.vendor)
        reports.append(audit_config(cfg, args.host, args.vendor))
    elif args.inventory:
        with open(args.inventory) as f:
            inv = yaml.safe_load(f)
        for entry in inv.get("devices", []):
            cfg = fetch_config(entry["host"], entry["username"],
                               entry.get("password", password), entry.get("vendor", "cisco_ios"))
            reports.append(audit_config(cfg, entry["host"], entry.get("vendor", "cisco_ios")))
    else:
        parser.error("Provide --host, --inventory, or --config-file")

    render_txt(reports)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    if args.report_format in ("json", "all"):
        render_json(reports, f"{args.output_dir}/audit_{ts}.json")
    if args.report_format in ("html", "all"):
        render_html(reports, f"{args.output_dir}/audit_{ts}.html")


if __name__ == "__main__":
    main()
