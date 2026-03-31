#!/usr/bin/env python3
"""
network_inventory.py
====================
Unified Network Inventory Collector
Discovers and catalogues: router interfaces, VLANs, BGP peers,
AWS VPC resources, subnets, and route tables into a unified JSON/CSV inventory.

Usage:
    python network_inventory.py --mode routers --inventory routers.yaml
    python network_inventory.py --mode aws     --region us-east-1
    python network_inventory.py --mode all     --inventory routers.yaml --region us-east-1

Author: Network Automation Portfolio
"""

import argparse
import csv
import json
import logging
import re
import sys
from dataclasses import dataclass, field, asdict
from datetime import datetime
from pathlib import Path

import yaml

try:
    import boto3
except ImportError:
    boto3 = None  # AWS mode will warn

try:
    from netmiko import ConnectHandler
except ImportError:
    ConnectHandler = None  # Router mode will warn

log = logging.getLogger("network_inventory")
logging.basicConfig(level=logging.INFO,
                    format="%(asctime)s [%(levelname)s] %(message)s")


# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------
@dataclass
class Interface:
    name: str
    ip_address: str = ""
    mask: str = ""
    status: str = ""
    protocol: str = ""
    description: str = ""
    mtu: int = 0


@dataclass
class BGPPeer:
    peer_ip: str
    asn: str
    state: str
    uptime: str
    prefixes_received: int = 0


@dataclass
class RouterInventory:
    host: str
    hostname: str = ""
    model: str = ""
    ios_version: str = ""
    serial: str = ""
    uptime: str = ""
    interfaces: list[Interface] = field(default_factory=list)
    bgp_peers: list[BGPPeer] = field(default_factory=list)
    vlans: list[dict] = field(default_factory=list)


@dataclass
class AWSSubnet:
    subnet_id: str
    name: str
    cidr: str
    az: str
    vpc_id: str
    public: bool
    available_ips: int
    state: str


@dataclass
class AWSVPCInventory:
    vpc_id: str
    name: str
    cidr: str
    region: str
    is_default: bool
    state: str
    subnets: list[AWSSubnet] = field(default_factory=list)
    igw_ids: list[str] = field(default_factory=list)
    nat_gw_ids: list[str] = field(default_factory=list)
    sg_count: int = 0
    endpoint_count: int = 0


# ---------------------------------------------------------------------------
# Router inventory collector
# ---------------------------------------------------------------------------
class RouterInventoryCollector:

    @staticmethod
    def _parse_interfaces_cisco(output: str) -> list[Interface]:
        interfaces = []
        pattern = re.compile(
            r"^(\S+)\s+is\s+(\w[\w ]*?),\s+line protocol is\s+(\w+)",
            re.MULTILINE
        )
        ip_pattern = re.compile(r"Internet address is (\d+\.\d+\.\d+\.\d+)/(\d+)")
        desc_pattern = re.compile(r"Description: (.+)")

        blocks = re.split(r"(?=^\S+\s+is\s+)", output, flags=re.MULTILINE)
        for block in blocks:
            m = pattern.match(block.strip())
            if not m:
                continue
            iface = Interface(
                name=m.group(1),
                status=m.group(2).strip(),
                protocol=m.group(3),
            )
            ip_m = ip_pattern.search(block)
            if ip_m:
                iface.ip_address = ip_m.group(1)
                iface.mask = ip_m.group(2)
            desc_m = desc_pattern.search(block)
            if desc_m:
                iface.description = desc_m.group(1).strip()
            mtu_m = re.search(r"MTU (\d+)", block)
            if mtu_m:
                iface.mtu = int(mtu_m.group(1))
            interfaces.append(iface)
        return interfaces

    @staticmethod
    def _parse_bgp_cisco(output: str) -> list[BGPPeer]:
        peers = []
        pattern = re.compile(
            r"(\d+\.\d+\.\d+\.\d+)\s+\d+\s+(\d+)\s+\d+\s+\d+\s+\d+\s+"
            r"(\d+:\d+:\d+|\w+)\s+\d+\s+\d+\s+(\d+)\s+\d+\s+(\w+)"
        )
        for m in pattern.finditer(output):
            peers.append(BGPPeer(
                peer_ip=m.group(1),
                asn=m.group(2),
                uptime=m.group(3),
                prefixes_received=int(m.group(4)),
                state=m.group(5),
            ))
        return peers

    @staticmethod
    def _parse_version_cisco(output: str) -> dict:
        info = {}
        patterns = {
            "hostname":    r"^(\S+)\s+uptime",
            "uptime":      r"uptime is (.+)",
            "ios_version": r"Cisco IOS.*Version\s+([\d\.\w\(\)]+)",
            "model":       r"cisco\s+(\S+)\s+\(.*\) processor",
            "serial":      r"Processor board ID\s+(\S+)",
        }
        for key, pat in patterns.items():
            m = re.search(pat, output, re.IGNORECASE | re.MULTILINE)
            if m:
                info[key] = m.group(1).strip()
        return info

    def collect(self, host: str, username: str, password: str,
                vendor: str = "cisco_ios", secret: str = "") -> RouterInventory:
        if not ConnectHandler:
            log.warning("netmiko not installed — skipping %s", host)
            return RouterInventory(host=host)
        log.info("Collecting inventory from %s", host)
        conn_dict = {"device_type": vendor, "host": host,
                     "username": username, "password": password}
        if secret:
            conn_dict["secret"] = secret
        conn = ConnectHandler(**conn_dict)
        if secret:
            conn.enable()

        version_out = conn.send_command("show version")
        iface_out   = conn.send_command("show interfaces")
        bgp_out     = conn.send_command("show bgp summary", use_textfsm=False)
        conn.disconnect()

        version_info = self._parse_version_cisco(version_out)
        inv = RouterInventory(
            host=host,
            hostname=version_info.get("hostname", host),
            model=version_info.get("model", ""),
            ios_version=version_info.get("ios_version", ""),
            serial=version_info.get("serial", ""),
            uptime=version_info.get("uptime", ""),
            interfaces=self._parse_interfaces_cisco(iface_out),
            bgp_peers=self._parse_bgp_cisco(bgp_out),
        )
        log.info("  %s: %d interfaces, %d BGP peers",
                 inv.hostname, len(inv.interfaces), len(inv.bgp_peers))
        return inv


# ---------------------------------------------------------------------------
# AWS inventory collector
# ---------------------------------------------------------------------------
class AWSInventoryCollector:
    def __init__(self, region: str):
        if not boto3:
            raise RuntimeError("boto3 not installed")
        self.region = region
        self.client = boto3.client("ec2", region_name=region)

    def _name_tag(self, tags: list[dict]) -> str:
        for t in (tags or []):
            if t["Key"] == "Name":
                return t["Value"]
        return ""

    def collect(self) -> list[AWSVPCInventory]:
        log.info("Collecting AWS inventory for region %s", self.region)
        vpcs_raw = self.client.describe_vpcs()["Vpcs"]
        subnets_raw = self.client.describe_subnets()["Subnets"]
        igws_raw = self.client.describe_internet_gateways()["InternetGateways"]
        nats_raw = self.client.describe_nat_gateways(
            Filters=[{"Name": "state", "Values": ["available"]}])["NatGateways"]
        sgs_raw  = self.client.describe_security_groups()["SecurityGroups"]
        eps_raw  = self.client.describe_vpc_endpoints(
            Filters=[{"Name": "state", "Values": ["available"]}])["VpcEndpoints"]

        # Build maps
        igw_map: dict[str, list[str]] = {}
        for igw in igws_raw:
            for att in igw.get("Attachments", []):
                igw_map.setdefault(att["VpcId"], []).append(igw["InternetGatewayId"])

        nat_map: dict[str, list[str]] = {}
        for nat in nats_raw:
            nat_map.setdefault(nat["VpcId"], []).append(nat["NatGatewayId"])

        sg_count: dict[str, int] = {}
        for sg in sgs_raw:
            sg_count[sg["VpcId"]] = sg_count.get(sg["VpcId"], 0) + 1

        ep_count: dict[str, int] = {}
        for ep in eps_raw:
            ep_count[ep["VpcId"]] = ep_count.get(ep["VpcId"], 0) + 1

        result = []
        for vpc in vpcs_raw:
            vpc_id = vpc["VpcId"]
            subs = [AWSSubnet(
                subnet_id=s["SubnetId"],
                name=self._name_tag(s.get("Tags", [])),
                cidr=s["CidrBlock"],
                az=s["AvailabilityZone"],
                vpc_id=vpc_id,
                public=s.get("MapPublicIpOnLaunch", False),
                available_ips=s.get("AvailableIpAddressCount", 0),
                state=s["State"],
            ) for s in subnets_raw if s["VpcId"] == vpc_id]

            result.append(AWSVPCInventory(
                vpc_id=vpc_id,
                name=self._name_tag(vpc.get("Tags", [])),
                cidr=vpc["CidrBlock"],
                region=self.region,
                is_default=vpc.get("IsDefault", False),
                state=vpc["State"],
                subnets=subs,
                igw_ids=igw_map.get(vpc_id, []),
                nat_gw_ids=nat_map.get(vpc_id, []),
                sg_count=sg_count.get(vpc_id, 0),
                endpoint_count=ep_count.get(vpc_id, 0),
            ))
            log.info("  VPC %s (%s): %d subnets", vpc_id,
                     self._name_tag(vpc.get("Tags", [])), len(subs))
        return result


# ---------------------------------------------------------------------------
# Export functions
# ---------------------------------------------------------------------------
def export_json(data: dict, path: str) -> None:
    Path(path).write_text(json.dumps(data, indent=2, default=str))
    log.info("JSON inventory: %s", path)


def export_csv_subnets(vpcs: list[AWSVPCInventory], path: str) -> None:
    with open(path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=[
            "vpc_id", "vpc_name", "subnet_id", "subnet_name",
            "cidr", "az", "public", "available_ips", "state"])
        writer.writeheader()
        for vpc in vpcs:
            for s in vpc.subnets:
                writer.writerow({
                    "vpc_id": vpc.vpc_id, "vpc_name": vpc.name,
                    "subnet_id": s.subnet_id, "subnet_name": s.name,
                    "cidr": s.cidr, "az": s.az, "public": s.public,
                    "available_ips": s.available_ips, "state": s.state,
                })
    log.info("CSV subnet inventory: %s", path)


def export_csv_routers(routers: list[RouterInventory], path: str) -> None:
    with open(path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=[
            "host", "hostname", "model", "ios_version",
            "serial", "uptime", "interface_count", "bgp_peer_count"])
        writer.writeheader()
        for r in routers:
            writer.writerow({
                "host": r.host, "hostname": r.hostname, "model": r.model,
                "ios_version": r.ios_version, "serial": r.serial,
                "uptime": r.uptime,
                "interface_count": len(r.interfaces),
                "bgp_peer_count": len(r.bgp_peers),
            })
    log.info("CSV router inventory: %s", path)


def print_summary(routers: list[RouterInventory], vpcs: list[AWSVPCInventory]) -> None:
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    print(f"\n{'='*60}")
    print(f"  NETWORK INVENTORY SUMMARY  — {ts}")
    print(f"{'='*60}")
    if routers:
        print(f"\n  ROUTERS ({len(routers)})")
        for r in routers:
            print(f"    {r.hostname:<20} {r.model:<20} {r.ios_version}")
            up = [i for i in r.interfaces if i.status == "up"]
            print(f"    Interfaces: {len(r.interfaces)} total / {len(up)} up")
            if r.bgp_peers:
                print(f"    BGP peers: {len(r.bgp_peers)}")
    if vpcs:
        print(f"\n  AWS VPCs ({len(vpcs)})")
        for v in vpcs:
            print(f"    {v.vpc_id:<22} {v.name:<25} {v.cidr}")
            print(f"    Subnets: {len(v.subnets)}  IGW: {len(v.igw_ids)}"
                  f"  NAT: {len(v.nat_gw_ids)}  SGs: {v.sg_count}  Endpoints: {v.endpoint_count}")
    print()


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def main():
    parser = argparse.ArgumentParser(description="Unified Network Inventory Collector")
    parser.add_argument("--mode",      choices=["routers", "aws", "all"], default="all")
    parser.add_argument("--inventory", help="YAML router inventory file")
    parser.add_argument("--region",    default="us-east-1")
    parser.add_argument("--output",    default="./inventory_output")
    parser.add_argument("--format",    choices=["json", "csv", "all"], default="all")
    args = parser.parse_args()

    Path(args.output).mkdir(parents=True, exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")

    routers: list[RouterInventory] = []
    vpcs: list[AWSVPCInventory] = []

    if args.mode in ("routers", "all") and args.inventory:
        import os
        with open(args.inventory) as f:
            inv = yaml.safe_load(f)
        collector = RouterInventoryCollector()
        for entry in inv.get("devices", []):
            password = entry.get("password", os.getenv("ROUTER_PASS", ""))
            r = collector.collect(host=entry["host"], username=entry["username"],
                                  password=password, vendor=entry.get("vendor", "cisco_ios"),
                                  secret=entry.get("secret", ""))
            routers.append(r)

    if args.mode in ("aws", "all"):
        if not boto3:
            log.error("boto3 not installed — AWS mode unavailable")
        else:
            aws_collector = AWSInventoryCollector(args.region)
            vpcs = aws_collector.collect()

    print_summary(routers, vpcs)

    if args.format in ("json", "all"):
        export_json({
            "collected_at": datetime.now().isoformat(),
            "routers": [asdict(r) for r in routers],
            "aws_vpcs": [asdict(v) for v in vpcs],
        }, f"{args.output}/inventory_{ts}.json")

    if args.format in ("csv", "all"):
        if routers:
            export_csv_routers(routers, f"{args.output}/routers_{ts}.csv")
        if vpcs:
            export_csv_subnets(vpcs, f"{args.output}/subnets_{ts}.csv")


if __name__ == "__main__":
    main()
