#!/usr/bin/env python3
"""
vpc_audit.py
============
AWS VPC & Network Security Auditor
Scans VPCs, Security Groups, NACLs, Flow Logs, and route tables for
misconfigurations against CIS AWS Foundations Benchmark and custom rules.

Usage:
    python vpc_audit.py --region us-east-1
    python vpc_audit.py --region us-east-1 --vpc-id vpc-0abc1234 --format html
    python vpc_audit.py --all-regions --format json --output ./reports/

Author: Network Automation Portfolio
"""

import argparse
import json
import logging
import sys
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from pathlib import Path

try:
    import boto3
    from botocore.exceptions import ClientError
except ImportError:
    print("[ERROR] boto3 not installed. Run: pip install boto3")
    sys.exit(1)

log = logging.getLogger("vpc_audit")
logging.basicConfig(level=logging.INFO,
                    format="%(asctime)s [%(levelname)s] %(message)s")

# ---------------------------------------------------------------------------
# Result types
# ---------------------------------------------------------------------------
PASS = "PASS"
FAIL = "FAIL"
WARN = "WARN"
INFO = "INFO"

CRITICAL = "CRITICAL"
HIGH     = "HIGH"
MEDIUM   = "MEDIUM"
LOW      = "LOW"


@dataclass
class Finding:
    check_id: str
    title: str
    severity: str
    status: str
    resource_id: str
    resource_type: str
    region: str
    detail: str = ""
    remediation: str = ""


@dataclass
class AuditReport:
    account_id: str
    region: str
    timestamp: str
    findings: list[Finding] = field(default_factory=list)

    @property
    def by_status(self) -> dict[str, list[Finding]]:
        result: dict[str, list[Finding]] = {PASS: [], FAIL: [], WARN: [], INFO: []}
        for f in self.findings:
            result.setdefault(f.status, []).append(f)
        return result

    @property
    def score(self) -> float:
        checks = [f for f in self.findings if f.status in (PASS, FAIL)]
        if not checks:
            return 100.0
        return round(sum(1 for c in checks if c.status == PASS) / len(checks) * 100, 1)


# ---------------------------------------------------------------------------
# Audit checks
# ---------------------------------------------------------------------------
class VPCAuditor:
    def __init__(self, region: str, vpc_filter: str = None):
        self.region     = region
        self.vpc_filter = vpc_filter
        self.client     = boto3.client("ec2", region_name=region)
        self.sts        = boto3.client("sts")
        try:
            self.account_id = self.sts.get_caller_identity()["Account"]
        except Exception:
            self.account_id = "unknown"
        self.findings: list[Finding] = []

    def _add(self, check_id, title, severity, status, resource_id,
             resource_type, detail="", remediation=""):
        self.findings.append(Finding(
            check_id=check_id, title=title, severity=severity,
            status=status, resource_id=resource_id,
            resource_type=resource_type, region=self.region,
            detail=detail, remediation=remediation,
        ))

    def _vpcs(self) -> list[dict]:
        filters = []
        if self.vpc_filter:
            filters.append({"Name": "vpc-id", "Values": [self.vpc_filter]})
        return self.client.describe_vpcs(Filters=filters)["Vpcs"]

    # ------------------------------------------------------------------
    # SG-001: Security group allows unrestricted SSH (0.0.0.0/0 port 22)
    def audit_sg_ssh_open(self):
        sgs = self.client.describe_security_groups()["SecurityGroups"]
        for sg in sgs:
            for perm in sg.get("IpPermissions", []):
                from_port = perm.get("FromPort", 0)
                to_port   = perm.get("ToPort", 65535)
                if not (from_port <= 22 <= to_port):
                    continue
                open_cidrs = [r["CidrIp"] for r in perm.get("IpRanges", [])
                              if r["CidrIp"] in ("0.0.0.0/0", "::/0")]
                if open_cidrs:
                    self._add("SG-001", "SSH open to 0.0.0.0/0", CRITICAL, FAIL,
                              sg["GroupId"], "SecurityGroup",
                              f"Inbound SSH unrestricted from {open_cidrs}",
                              "Restrict SSH to known management CIDRs only")
                else:
                    self._add("SG-001", "SSH open to 0.0.0.0/0", CRITICAL, PASS,
                              sg["GroupId"], "SecurityGroup")

    # ------------------------------------------------------------------
    # SG-002: Security group allows unrestricted RDP
    def audit_sg_rdp_open(self):
        sgs = self.client.describe_security_groups()["SecurityGroups"]
        for sg in sgs:
            for perm in sg.get("IpPermissions", []):
                fp, tp = perm.get("FromPort", 0), perm.get("ToPort", 65535)
                if not (fp <= 3389 <= tp):
                    continue
                open_cidrs = [r["CidrIp"] for r in perm.get("IpRanges", [])
                              if r["CidrIp"] in ("0.0.0.0/0", "::/0")]
                if open_cidrs:
                    self._add("SG-002", "RDP open to 0.0.0.0/0", CRITICAL, FAIL,
                              sg["GroupId"], "SecurityGroup",
                              f"RDP unrestricted from {open_cidrs}",
                              "Restrict RDP to VPN/bastion CIDRs")

    # ------------------------------------------------------------------
    # SG-003: Default security group is not empty
    def audit_sg_default_not_empty(self):
        sgs = self.client.describe_security_groups()["SecurityGroups"]
        for sg in sgs:
            if sg["GroupName"] != "default":
                continue
            ingress = sg.get("IpPermissions", [])
            egress  = sg.get("IpPermissionsEgress", [])
            # A truly empty default SG has no ingress and only an allow-all egress
            non_default_egress = [e for e in egress
                                   if not (e.get("IpProtocol") == "-1" and
                                           any(r.get("CidrIp") == "0.0.0.0/0"
                                               for r in e.get("IpRanges", [])))]
            if ingress or non_default_egress:
                self._add("SG-003", "Default SG has active rules", HIGH, FAIL,
                          sg["GroupId"], "SecurityGroup",
                          f"{len(ingress)} ingress, {len(non_default_egress)} non-default egress rules",
                          "Remove all rules from the default SG; use dedicated SGs")
            else:
                self._add("SG-003", "Default SG has active rules", HIGH, PASS,
                          sg["GroupId"], "SecurityGroup", "Default SG is clean")

    # ------------------------------------------------------------------
    # VPC-001: Flow logs enabled
    def audit_flow_logs(self):
        for vpc in self._vpcs():
            vpc_id = vpc["VpcId"]
            logs = self.client.describe_flow_logs(
                Filters=[{"Name": "resource-id", "Values": [vpc_id]}])["FlowLogs"]
            active = [l for l in logs if l["FlowLogStatus"] == "ACTIVE"]
            if active:
                self._add("VPC-001", "VPC Flow Logs enabled", MEDIUM, PASS,
                          vpc_id, "VPC", f"{len(active)} active flow log(s)")
            else:
                self._add("VPC-001", "VPC Flow Logs enabled", MEDIUM, FAIL,
                          vpc_id, "VPC",
                          "No active flow logs — network traffic is not auditable",
                          "Enable VPC Flow Logs to CloudWatch Logs or S3")

    # ------------------------------------------------------------------
    # VPC-002: Default VPC should not exist (or not be used)
    def audit_default_vpc(self):
        for vpc in self._vpcs():
            if vpc.get("IsDefault"):
                self._add("VPC-002", "Default VPC exists", LOW, WARN,
                          vpc["VpcId"], "VPC",
                          "Default VPC exists and may be misconfigured or unused",
                          "Delete the default VPC if not needed to reduce attack surface")

    # ------------------------------------------------------------------
    # VPC-003: No overly permissive NACLs (0.0.0.0/0 allow all)
    def audit_nacl_permissive(self):
        for vpc in self._vpcs():
            vpc_id = vpc["VpcId"]
            nacls = self.client.describe_network_acls(
                Filters=[{"Name": "vpc-id", "Values": [vpc_id]}])["NetworkAcls"]
            for nacl in nacls:
                for entry in nacl.get("Entries", []):
                    if (entry.get("RuleAction") == "allow"
                            and entry.get("Protocol") == "-1"
                            and entry.get("CidrBlock") in ("0.0.0.0/0", "::/0")
                            and not entry.get("Egress", False)):
                        self._add("VPC-003", "NACL allows all inbound traffic", HIGH, FAIL,
                                  nacl["NetworkAclId"], "NetworkACL",
                                  f"Rule {entry['RuleNumber']}: allow all inbound from any",
                                  "Restrict NACL rules to required ports and source CIDRs")
                        break

    # ------------------------------------------------------------------
    # RT-001: No route table allows 0.0.0.0/0 → IGW in private subnet
    def audit_private_subnet_igw_route(self):
        for vpc in self._vpcs():
            vpc_id = vpc["VpcId"]
            rts = self.client.describe_route_tables(
                Filters=[{"Name": "vpc-id", "Values": [vpc_id]}])["RouteTables"]
            for rt in rts:
                rt_name = next((t["Value"] for t in rt.get("Tags", []) if t["Key"] == "Name"), "")
                is_private = "private" in rt_name.lower() or "data" in rt_name.lower()
                for route in rt.get("Routes", []):
                    if (route.get("DestinationCidrBlock") == "0.0.0.0/0"
                            and "GatewayId" in route
                            and route["GatewayId"].startswith("igw-")
                            and is_private):
                        self._add("RT-001", "Private route table routes to IGW", CRITICAL, FAIL,
                                  rt["RouteTableId"], "RouteTable",
                                  f"Default route {rt_name!r} goes directly to IGW",
                                  "Route private subnets through NAT gateway, not IGW")

    # ------------------------------------------------------------------
    # IGW-001: IGW not attached to more than one VPC
    def audit_igw_attachment(self):
        igws = self.client.describe_internet_gateways()["InternetGateways"]
        for igw in igws:
            attachments = igw.get("Attachments", [])
            if len(attachments) > 1:
                self._add("IGW-001", "IGW attached to multiple VPCs", HIGH, FAIL,
                          igw["InternetGatewayId"], "InternetGateway",
                          f"Attached to {len(attachments)} VPCs: {[a['VpcId'] for a in attachments]}")

    # ------------------------------------------------------------------
    # EP-001: VPC endpoints used for S3/DynamoDB (avoid NAT hairpin)
    def audit_vpc_endpoints(self):
        for vpc in self._vpcs():
            vpc_id = vpc["VpcId"]
            eps = self.client.describe_vpc_endpoints(
                Filters=[{"Name": "vpc-id", "Values": [vpc_id]},
                         {"Name": "state",  "Values": ["available"]}])["VpcEndpoints"]
            services = {e["ServiceName"].split(".")[-1] for e in eps}
            if "s3" not in services:
                self._add("EP-001", "S3 VPC Gateway endpoint missing", MEDIUM, WARN,
                          vpc_id, "VPC",
                          "S3 traffic routes through NAT — costly and inefficient",
                          "Add a free S3 Gateway endpoint to save NAT costs and improve security")
            else:
                self._add("EP-001", "S3 VPC Gateway endpoint missing", MEDIUM, PASS,
                          vpc_id, "VPC", "S3 endpoint present")

    # ------------------------------------------------------------------
    # RUN ALL
    def run(self) -> AuditReport:
        log.info("Starting VPC audit — account %s region %s", self.account_id, self.region)
        self.audit_sg_ssh_open()
        self.audit_sg_rdp_open()
        self.audit_sg_default_not_empty()
        self.audit_flow_logs()
        self.audit_default_vpc()
        self.audit_nacl_permissive()
        self.audit_private_subnet_igw_route()
        self.audit_igw_attachment()
        self.audit_vpc_endpoints()
        ts = datetime.now(timezone.utc).isoformat()
        return AuditReport(account_id=self.account_id, region=self.region,
                           timestamp=ts, findings=self.findings)


# ---------------------------------------------------------------------------
# Report renderers
# ---------------------------------------------------------------------------
def render_text(report: AuditReport) -> None:
    by_status = report.by_status
    print(f"\n{'='*72}")
    print(f"  VPC AUDIT  |  Account: {report.account_id}  Region: {report.region}")
    print(f"  Score: {report.score}%  |  {report.timestamp}")
    print(f"  PASS:{len(by_status[PASS])}  FAIL:{len(by_status[FAIL])}  "
          f"WARN:{len(by_status[WARN])}")
    print(f"{'='*72}")
    sev_order = {CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3}
    for f in sorted(report.findings, key=lambda x: sev_order.get(x.severity, 9)):
        icon = {"PASS": "✓", "FAIL": "✗", "WARN": "⚠", "INFO": "ℹ"}.get(f.status, "?")
        print(f"  {icon} [{f.check_id}] {f.severity:<8} {f.title} — {f.resource_id}")
        if f.status in (FAIL, WARN) and f.detail:
            print(f"       Detail:      {f.detail}")
        if f.remediation:
            print(f"       Remediation: {f.remediation}")
    print()


def render_json_report(report: AuditReport, path: str) -> None:
    Path(path).write_text(json.dumps(asdict(report), indent=2))
    log.info("JSON report: %s", path)


def render_html_report(report: AuditReport, path: str) -> None:
    sev_color = {CRITICAL: "#ef4444", HIGH: "#f97316", MEDIUM: "#eab308", LOW: "#22c55e"}
    status_color = {PASS: "#22c55e", FAIL: "#ef4444", WARN: "#f59e0b", INFO: "#60a5fa"}
    rows = ""
    sev_order = {CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3}
    for f in sorted(report.findings, key=lambda x: (x.status != FAIL, sev_order.get(x.severity,9))):
        rows += f"""<tr>
          <td>{f.check_id}</td>
          <td style="color:{sev_color.get(f.severity,'#fff')}">{f.severity}</td>
          <td style="color:{status_color.get(f.status,'#fff')};font-weight:700">{f.status}</td>
          <td>{f.title}</td>
          <td><code>{f.resource_id}</code></td>
          <td>{f.resource_type}</td>
          <td>{f.detail}</td>
          <td>{f.remediation}</td>
        </tr>"""

    score_color = "#22c55e" if report.score >= 80 else "#f97316" if report.score >= 60 else "#ef4444"
    html = f"""<!DOCTYPE html>
<html><head><meta charset="UTF-8"><title>VPC Audit — {report.account_id}</title>
<style>
body{{font-family:monospace;background:#0f172a;color:#e2e8f0;padding:2rem;margin:0}}
h1{{color:#38bdf8}} .meta{{color:#94a3b8;margin-bottom:1.5rem}}
.score{{font-size:3rem;font-weight:800;color:{score_color}}}
table{{width:100%;border-collapse:collapse;font-size:.8rem}}
th{{background:#1e293b;color:#94a3b8;padding:.6rem;text-align:left;border-bottom:2px solid #334155}}
td{{padding:.45rem .6rem;border-bottom:1px solid #1e293b;vertical-align:top}}
tr:hover td{{background:#1e293b}} code{{color:#7dd3fc}}
</style></head><body>
<h1>🛡 AWS VPC Security Audit</h1>
<div class="meta">
  Account: <strong>{report.account_id}</strong> &nbsp;|&nbsp;
  Region: <strong>{report.region}</strong> &nbsp;|&nbsp;
  {report.timestamp}<br>
  Compliance Score: <span class="score">{report.score}%</span>
</div>
<table>
<thead><tr><th>ID</th><th>Severity</th><th>Status</th><th>Check</th>
<th>Resource</th><th>Type</th><th>Detail</th><th>Remediation</th></tr></thead>
<tbody>{rows}</tbody>
</table></body></html>"""
    Path(path).write_text(html)
    log.info("HTML report: %s", path)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def main():
    parser = argparse.ArgumentParser(description="AWS VPC Security Auditor")
    parser.add_argument("--region",      default="us-east-1")
    parser.add_argument("--all-regions", action="store_true")
    parser.add_argument("--vpc-id",      help="Limit audit to specific VPC")
    parser.add_argument("--format",      choices=["txt", "json", "html", "all"], default="txt")
    parser.add_argument("--output",      default="./vpc_audit_reports")
    args = parser.parse_args()

    Path(args.output).mkdir(parents=True, exist_ok=True)

    if args.all_regions:
        regions = [r["RegionName"] for r in
                   boto3.client("ec2", region_name="us-east-1")
                   .describe_regions()["Regions"]]
    else:
        regions = [args.region]

    all_reports = []
    for region in regions:
        auditor = VPCAuditor(region=region, vpc_filter=args.vpc_id)
        try:
            report = auditor.run()
            all_reports.append(report)
        except ClientError as e:
            log.warning("Skipping region %s: %s", region, e)
            continue

    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    for report in all_reports:
        render_text(report)
        if args.format in ("json", "all"):
            render_json_report(report, f"{args.output}/vpc_audit_{report.region}_{ts}.json")
        if args.format in ("html", "all"):
            render_html_report(report, f"{args.output}/vpc_audit_{report.region}_{ts}.html")


if __name__ == "__main__":
    main()
