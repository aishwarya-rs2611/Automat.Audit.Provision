#!/usr/bin/env python3
"""
router_config.py
================
Automated Router Configuration Manager
Supports Cisco IOS, Juniper JunOS, and Arista EOS via SSH (Netmiko).

Usage:
    python router_config.py --host 192.168.1.1 --vendor cisco --action push_acl
    python router_config.py --inventory routers.yaml --action baseline

Author: Network Automation Portfolio
"""

import argparse
import logging
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

import yaml

try:
    from netmiko import ConnectHandler, NetmikoTimeoutException, NetmikoAuthenticationException
except ImportError:
    print("[ERROR] netmiko not installed. Run: pip install netmiko")
    sys.exit(1)

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s — %(message)s",
    handlers=[
        logging.StreamHandler(sys.stdout),
        logging.FileHandler("router_config.log"),
    ],
)
log = logging.getLogger("router_config")


# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------
@dataclass
class RouterDevice:
    host: str
    username: str
    password: str
    vendor: str = "cisco_ios"          # netmiko device_type
    port: int = 22
    secret: str = ""                   # enable secret
    timeout: int = 30
    session_log: Optional[str] = None

    def to_netmiko_dict(self) -> dict:
        d = {
            "device_type": self.vendor,
            "host": self.host,
            "username": self.username,
            "password": self.password,
            "port": self.port,
            "timeout": self.timeout,
        }
        if self.secret:
            d["secret"] = self.secret
        if self.session_log:
            d["session_log"] = self.session_log
        return d


@dataclass
class ConfigResult:
    host: str
    action: str
    success: bool
    output: str = ""
    error: str = ""
    duration_sec: float = 0.0


# ---------------------------------------------------------------------------
# Baseline templates
# ---------------------------------------------------------------------------
CISCO_BASELINE_COMMANDS = [
    # Security hardening
    "service password-encryption",
    "no ip http server",
    "no ip http secure-server",
    "no cdp run",
    "no ip source-route",
    # NTP
    "ntp server 169.254.169.123 prefer",
    # Logging
    "logging buffered 16384 informational",
    "logging trap informational",
    # SNMP v3
    "no snmp-server community public",
    "no snmp-server community private",
    # SSH hardening
    "ip ssh version 2",
    "ip ssh time-out 60",
    "ip ssh authentication-retries 3",
    # AAA
    "aaa new-model",
    "aaa authentication login default local",
    "aaa authorization exec default local",
]

JUNOS_BASELINE_SET = [
    "set system services ssh protocol-version v2",
    "set system services ssh max-sessions-per-connection 1",
    "delete snmp community public",
    "set system ntp server 169.254.169.123",
    "set system syslog file messages any notice",
]

ACL_MGMT_BLOCK_COMMANDS = [
    "ip access-list extended MGMT_RESTRICT",
    " permit tcp 10.0.0.0 0.0.0.255 any eq 22",
    " permit icmp 10.0.0.0 0.0.0.255 any",
    " deny   ip any any log",
]


# ---------------------------------------------------------------------------
# Core functions
# ---------------------------------------------------------------------------
def load_inventory(path: str) -> list[RouterDevice]:
    """Load device inventory from YAML file."""
    with open(path) as f:
        data = yaml.safe_load(f)
    devices = []
    for entry in data.get("devices", []):
        devices.append(RouterDevice(**entry))
    log.info("Loaded %d devices from %s", len(devices), path)
    return devices


def connect(device: RouterDevice):
    """Establish SSH session. Returns Netmiko connection object."""
    log.info("Connecting to %s (%s)", device.host, device.vendor)
    conn = ConnectHandler(**device.to_netmiko_dict())
    if device.secret:
        conn.enable()
    log.info("Connected to %s", device.host)
    return conn


def push_commands(device: RouterDevice, commands: list[str]) -> ConfigResult:
    """Send a list of config commands to a device."""
    start = time.time()
    try:
        conn = connect(device)
        output = conn.send_config_set(commands)
        conn.save_config()
        conn.disconnect()
        return ConfigResult(
            host=device.host,
            action="push_commands",
            success=True,
            output=output,
            duration_sec=round(time.time() - start, 2),
        )
    except (NetmikoTimeoutException, NetmikoAuthenticationException, Exception) as exc:
        log.error("Failed on %s: %s", device.host, exc)
        return ConfigResult(
            host=device.host,
            action="push_commands",
            success=False,
            error=str(exc),
            duration_sec=round(time.time() - start, 2),
        )


def push_baseline(device: RouterDevice) -> ConfigResult:
    """Apply CIS-style security baseline depending on vendor."""
    vendor_map = {
        "cisco_ios": CISCO_BASELINE_COMMANDS,
        "juniper_junos": JUNOS_BASELINE_SET,
    }
    cmds = vendor_map.get(device.vendor, CISCO_BASELINE_COMMANDS)
    log.info("Pushing baseline to %s (%s commands)", device.host, len(cmds))
    result = push_commands(device, cmds)
    result.action = "push_baseline"
    return result


def push_acl(device: RouterDevice) -> ConfigResult:
    """Deploy management ACL to restrict SSH/ICMP access."""
    log.info("Deploying MGMT ACL on %s", device.host)
    result = push_commands(device, ACL_MGMT_BLOCK_COMMANDS)
    result.action = "push_acl"
    return result


def backup_config(device: RouterDevice, output_dir: str = "./backups") -> ConfigResult:
    """Pull running-config and save to disk."""
    start = time.time()
    Path(output_dir).mkdir(parents=True, exist_ok=True)
    try:
        conn = connect(device)
        running_cfg = conn.send_command("show running-config")
        conn.disconnect()
        ts = int(time.time())
        outfile = Path(output_dir) / f"{device.host}_{ts}.cfg"
        outfile.write_text(running_cfg)
        log.info("Config backed up to %s", outfile)
        return ConfigResult(
            host=device.host,
            action="backup_config",
            success=True,
            output=str(outfile),
            duration_sec=round(time.time() - start, 2),
        )
    except Exception as exc:
        log.error("Backup failed for %s: %s", device.host, exc)
        return ConfigResult(
            host=device.host,
            action="backup_config",
            success=False,
            error=str(exc),
            duration_sec=round(time.time() - start, 2),
        )


def rollback_config(device: RouterDevice, backup_file: str) -> ConfigResult:
    """Restore a saved configuration backup to the device."""
    log.info("Rolling back %s from %s", device.host, backup_file)
    cfg_lines = Path(backup_file).read_text().splitlines()
    # Strip 'Building configuration' header lines
    cfg_lines = [l for l in cfg_lines if not l.startswith("Building") and l.strip()]
    return push_commands(device, cfg_lines)


def print_summary(results: list[ConfigResult]) -> None:
    ok  = sum(1 for r in results if r.success)
    fail = len(results) - ok
    print("\n" + "=" * 60)
    print(f"  SUMMARY  |  OK: {ok}  FAILED: {fail}  TOTAL: {len(results)}")
    print("=" * 60)
    for r in results:
        status = "✓" if r.success else "✗"
        print(f"  {status}  {r.host:<20}  {r.action:<20}  {r.duration_sec}s")
        if not r.success:
            print(f"       ERROR: {r.error}")
    print()


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------
def main():
    parser = argparse.ArgumentParser(description="Automated Router Configurator")
    parser.add_argument("--host",      help="Single device IP/hostname")
    parser.add_argument("--vendor",    default="cisco_ios", help="Netmiko device_type")
    parser.add_argument("--username",  default="admin")
    parser.add_argument("--password",  default="", help="SSH password (or use env ROUTER_PASS)")
    parser.add_argument("--inventory", help="YAML inventory file")
    parser.add_argument("--action",    choices=["baseline", "push_acl", "backup", "rollback"],
                        default="baseline")
    parser.add_argument("--backup-file", help="Config file for rollback action")
    parser.add_argument("--output-dir",  default="./backups")
    args = parser.parse_args()

    import os
    password = args.password or os.getenv("ROUTER_PASS", "")

    # Build device list
    if args.inventory:
        devices = load_inventory(args.inventory)
    elif args.host:
        devices = [RouterDevice(host=args.host, username=args.username,
                                password=password, vendor=args.vendor)]
    else:
        parser.error("Provide --host or --inventory")

    # Dispatch action
    results: list[ConfigResult] = []
    for device in devices:
        if args.action == "baseline":
            results.append(push_baseline(device))
        elif args.action == "push_acl":
            results.append(push_acl(device))
        elif args.action == "backup":
            results.append(backup_config(device, args.output_dir))
        elif args.action == "rollback":
            if not args.backup_file:
                parser.error("--backup-file required for rollback")
            results.append(rollback_config(device, args.backup_file))

    print_summary(results)
    sys.exit(0 if all(r.success for r in results) else 1)


if __name__ == "__main__":
    main()
