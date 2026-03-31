#!/usr/bin/env python3
"""
vpc_provision.py
================
AWS VPC Provisioner using Boto3
Creates full VPC topology: subnets, route tables, IGW, NAT, security groups,
VPC endpoints, and optionally a Transit Gateway attachment.

Usage:
    python vpc_provision.py --name prod-vpc --cidr 10.0.0.0/16 --region us-east-1
    python vpc_provision.py --config vpc_config.yaml
    python vpc_provision.py --teardown --vpc-id vpc-0abc1234

Author: Network Automation Portfolio
"""

import argparse
import ipaddress
import json
import logging
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

import yaml

try:
    import boto3
    from botocore.exceptions import ClientError, BotoCoreError
except ImportError:
    print("[ERROR] boto3 not installed. Run: pip install boto3")
    sys.exit(1)

log = logging.getLogger("vpc_provision")
logging.basicConfig(level=logging.INFO,
                    format="%(asctime)s [%(levelname)s] %(message)s")


# ---------------------------------------------------------------------------
# Configuration model
# ---------------------------------------------------------------------------
@dataclass
class SubnetConfig:
    name: str
    cidr: str
    az: str
    public: bool = False
    type: str = "private"   # private | public | data | mgmt


@dataclass
class VPCConfig:
    name: str
    cidr: str
    region: str = "us-east-1"
    enable_dns_hostnames: bool = True
    enable_dns_support: bool = True
    enable_nat_gateway: bool = True
    enable_flow_logs: bool = True
    enable_s3_endpoint: bool = True
    enable_ssm_endpoints: bool = True
    tags: dict = field(default_factory=dict)
    subnets: list[SubnetConfig] = field(default_factory=list)

    @classmethod
    def from_yaml(cls, path: str) -> "VPCConfig":
        with open(path) as f:
            data = yaml.safe_load(f)
        subnets = [SubnetConfig(**s) for s in data.pop("subnets", [])]
        obj = cls(**{k: v for k, v in data.items() if k != "subnets"})
        obj.subnets = subnets
        return obj

    @classmethod
    def default_three_tier(cls, name: str, cidr: str, region: str) -> "VPCConfig":
        """Generate a standard 3-tier VPC (public/private/data) across 3 AZs."""
        net = ipaddress.ip_network(cidr)
        subnets_cidrs = list(net.subnets(new_prefix=net.prefixlen + 4))
        azs = ["a", "b", "c"]
        tiers = ["public", "private", "data"]
        subnets = []
        idx = 0
        for tier in tiers:
            for az in azs:
                subnets.append(SubnetConfig(
                    name=f"{name}-{tier}-{region}{az}",
                    cidr=str(subnets_cidrs[idx]),
                    az=f"{region}{az}",
                    public=(tier == "public"),
                    type=tier,
                ))
                idx += 1
        return cls(
            name=name, cidr=cidr, region=region,
            subnets=subnets,
            tags={"Environment": "production", "ManagedBy": "vpc_provision.py"},
        )


# ---------------------------------------------------------------------------
# Provisioner
# ---------------------------------------------------------------------------
class VPCProvisioner:
    def __init__(self, region: str, dry_run: bool = False):
        self.region   = region
        self.dry_run  = dry_run
        self.ec2       = boto3.resource("ec2", region_name=region)
        self.ec2_client = boto3.client("ec2", region_name=region)
        self.logs_client = boto3.client("logs", region_name=region)
        self.iam_client  = boto3.client("iam", region_name=region)
        self._created: dict = {}     # tracks created resource IDs for rollback

    # ------------------------------------------------------------------
    def _tag(self, name: str, extra: dict = None) -> list[dict]:
        tags = [{"Key": "Name", "Value": name}]
        if extra:
            tags += [{"Key": k, "Value": v} for k, v in extra.items()]
        return tags

    def _wait(self, resource_type: str, resource_id: str, state: str) -> None:
        waiter = self.ec2_client.get_waiter(f"{resource_type}_{state}")
        log.info("Waiting for %s %s to be %s...", resource_type, resource_id, state)
        waiter.wait(**{f"{resource_type.replace('_','').title().lower()}Ids": [resource_id]})

    # ------------------------------------------------------------------
    # VPC
    def create_vpc(self, cfg: VPCConfig) -> str:
        log.info("Creating VPC %s (%s)", cfg.name, cfg.cidr)
        if self.dry_run:
            return "vpc-dryrun"
        vpc = self.ec2_client.create_vpc(
            CidrBlock=cfg.cidr,
            AmazonProvidedIpv6CidrBlock=False,
            TagSpecifications=[{
                "ResourceType": "vpc",
                "Tags": self._tag(cfg.name, cfg.tags),
            }],
        )["Vpc"]
        vpc_id = vpc["VpcId"]
        self._created["vpc_id"] = vpc_id
        self._wait("vpc", vpc_id, "available")

        # Enable DNS
        self.ec2_client.modify_vpc_attribute(VpcId=vpc_id,
                                              EnableDnsHostnames={"Value": cfg.enable_dns_hostnames})
        self.ec2_client.modify_vpc_attribute(VpcId=vpc_id,
                                              EnableDnsSupport={"Value": cfg.enable_dns_support})
        log.info("VPC created: %s", vpc_id)
        return vpc_id

    # ------------------------------------------------------------------
    # Internet Gateway
    def create_igw(self, vpc_id: str, vpc_name: str) -> str:
        log.info("Creating Internet Gateway for %s", vpc_id)
        if self.dry_run:
            return "igw-dryrun"
        igw = self.ec2_client.create_internet_gateway(
            TagSpecifications=[{"ResourceType": "internet-gateway",
                                "Tags": self._tag(f"{vpc_name}-igw")}]
        )["InternetGateway"]
        igw_id = igw["InternetGatewayId"]
        self.ec2_client.attach_internet_gateway(InternetGatewayId=igw_id, VpcId=vpc_id)
        self._created["igw_id"] = igw_id
        log.info("IGW created and attached: %s", igw_id)
        return igw_id

    # ------------------------------------------------------------------
    # Subnets
    def create_subnets(self, vpc_id: str, subnet_cfgs: list[SubnetConfig]) -> dict[str, str]:
        """Returns {subnet_name: subnet_id}"""
        subnet_ids: dict[str, str] = {}
        if self.dry_run:
            return {s.name: f"subnet-dryrun-{i}" for i, s in enumerate(subnet_cfgs)}
        for s in subnet_cfgs:
            log.info("Creating subnet %s (%s) in %s", s.name, s.cidr, s.az)
            subnet = self.ec2_client.create_subnet(
                VpcId=vpc_id,
                CidrBlock=s.cidr,
                AvailabilityZone=s.az,
                TagSpecifications=[{"ResourceType": "subnet",
                                    "Tags": self._tag(s.name, {"Tier": s.type})}]
            )["Subnet"]
            sid = subnet["SubnetId"]
            if s.public:
                self.ec2_client.modify_subnet_attribute(
                    SubnetId=sid,
                    MapPublicIpOnLaunch={"Value": True}
                )
            subnet_ids[s.name] = sid
        self._created["subnet_ids"] = list(subnet_ids.values())
        return subnet_ids

    # ------------------------------------------------------------------
    # NAT Gateway
    def create_nat_gateway(self, public_subnet_id: str, name: str) -> str:
        log.info("Creating Elastic IP for NAT gateway")
        if self.dry_run:
            return "nat-dryrun"
        eip = self.ec2_client.allocate_address(Domain="vpc")
        alloc_id = eip["AllocationId"]
        log.info("Creating NAT gateway in %s", public_subnet_id)
        nat = self.ec2_client.create_nat_gateway(
            SubnetId=public_subnet_id,
            AllocationId=alloc_id,
            TagSpecifications=[{"ResourceType": "natgateway",
                                "Tags": self._tag(f"{name}-nat")}],
        )["NatGateway"]
        nat_id = nat["NatGatewayId"]
        waiter = self.ec2_client.get_waiter("nat_gateway_available")
        waiter.wait(NatGatewayIds=[nat_id])
        self._created["nat_id"] = nat_id
        self._created["eip_alloc_id"] = alloc_id
        log.info("NAT gateway ready: %s", nat_id)
        return nat_id

    # ------------------------------------------------------------------
    # Route tables
    def create_route_tables(self, vpc_id: str, igw_id: str, nat_id: str,
                             subnet_ids: dict[str, str],
                             subnet_cfgs: list[SubnetConfig],
                             vpc_name: str) -> dict[str, str]:
        if self.dry_run:
            return {}
        rt_ids = {}
        # Public route table
        pub_rt = self.ec2_client.create_route_table(
            VpcId=vpc_id,
            TagSpecifications=[{"ResourceType": "route-table",
                                "Tags": self._tag(f"{vpc_name}-rt-public")}]
        )["RouteTable"]["RouteTableId"]
        self.ec2_client.create_route(RouteTableId=pub_rt,
                                      DestinationCidrBlock="0.0.0.0/0",
                                      GatewayId=igw_id)
        rt_ids["public"] = pub_rt

        # Private route table (one per AZ for HA)
        azs_seen = {}
        for s in subnet_cfgs:
            if s.type in ("private", "data") and s.az not in azs_seen:
                rt = self.ec2_client.create_route_table(
                    VpcId=vpc_id,
                    TagSpecifications=[{"ResourceType": "route-table",
                                        "Tags": self._tag(f"{vpc_name}-rt-private-{s.az}")}]
                )["RouteTable"]["RouteTableId"]
                if nat_id and nat_id != "nat-dryrun":
                    self.ec2_client.create_route(RouteTableId=rt,
                                                  DestinationCidrBlock="0.0.0.0/0",
                                                  NatGatewayId=nat_id)
                azs_seen[s.az] = rt
                rt_ids[s.az] = rt

        # Associate subnets
        for s in subnet_cfgs:
            sid = subnet_ids.get(s.name)
            if not sid:
                continue
            if s.type == "public":
                self.ec2_client.associate_route_table(SubnetId=sid, RouteTableId=rt_ids["public"])
            elif s.az in azs_seen:
                self.ec2_client.associate_route_table(SubnetId=sid, RouteTableId=azs_seen[s.az])

        log.info("Route tables created: %d", len(rt_ids))
        self._created["route_table_ids"] = list(rt_ids.values())
        return rt_ids

    # ------------------------------------------------------------------
    # Security Groups
    def create_default_security_groups(self, vpc_id: str, vpc_name: str) -> dict[str, str]:
        if self.dry_run:
            return {}
        sg_ids = {}

        # Bastion SG — SSH from known CIDR only
        bastion_sg = self.ec2_client.create_security_group(
            GroupName=f"{vpc_name}-bastion-sg",
            Description="Bastion host — SSH ingress from corp only",
            VpcId=vpc_id,
            TagSpecifications=[{"ResourceType": "security-group",
                                "Tags": self._tag(f"{vpc_name}-bastion-sg")}]
        )["GroupId"]
        self.ec2_client.authorize_security_group_ingress(
            GroupId=bastion_sg,
            IpPermissions=[{
                "IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
                "IpRanges": [{"CidrIp": "10.0.0.0/8", "Description": "Corp network"}],
            }]
        )
        sg_ids["bastion"] = bastion_sg

        # App SG — HTTP/HTTPS from public subnets
        app_sg = self.ec2_client.create_security_group(
            GroupName=f"{vpc_name}-app-sg",
            Description="Application tier",
            VpcId=vpc_id,
            TagSpecifications=[{"ResourceType": "security-group",
                                "Tags": self._tag(f"{vpc_name}-app-sg")}]
        )["GroupId"]
        self.ec2_client.authorize_security_group_ingress(
            GroupId=app_sg,
            IpPermissions=[
                {"IpProtocol": "tcp", "FromPort": 80,  "ToPort": 80,
                 "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
                {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443,
                 "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
            ]
        )
        sg_ids["app"] = app_sg

        # Data SG — PostgreSQL/MySQL from app SG only
        data_sg = self.ec2_client.create_security_group(
            GroupName=f"{vpc_name}-data-sg",
            Description="Data tier — DB ports from app tier",
            VpcId=vpc_id,
            TagSpecifications=[{"ResourceType": "security-group",
                                "Tags": self._tag(f"{vpc_name}-data-sg")}]
        )["GroupId"]
        self.ec2_client.authorize_security_group_ingress(
            GroupId=data_sg,
            IpPermissions=[
                {"IpProtocol": "tcp", "FromPort": 5432, "ToPort": 5432,
                 "UserIdGroupPairs": [{"GroupId": app_sg, "Description": "App tier"}]},
                {"IpProtocol": "tcp", "FromPort": 3306, "ToPort": 3306,
                 "UserIdGroupPairs": [{"GroupId": app_sg, "Description": "App tier"}]},
            ]
        )
        sg_ids["data"] = data_sg

        log.info("Security groups created: %s", sg_ids)
        self._created["security_group_ids"] = list(sg_ids.values())
        return sg_ids

    # ------------------------------------------------------------------
    # VPC Endpoints
    def create_vpc_endpoints(self, vpc_id: str, route_table_ids: list[str], vpc_name: str) -> None:
        if self.dry_run:
            return
        # S3 Gateway endpoint (free)
        ep = self.ec2_client.create_vpc_endpoint(
            VpcId=vpc_id,
            ServiceName=f"com.amazonaws.{self.region}.s3",
            VpcEndpointType="Gateway",
            RouteTableIds=route_table_ids,
            TagSpecifications=[{"ResourceType": "vpc-endpoint",
                                "Tags": self._tag(f"{vpc_name}-s3-endpoint")}]
        )
        log.info("S3 VPC endpoint: %s", ep["VpcEndpoint"]["VpcEndpointId"])

    # ------------------------------------------------------------------
    # VPC Flow Logs
    def create_flow_logs(self, vpc_id: str, vpc_name: str) -> None:
        if self.dry_run:
            return
        log_group = f"/aws/vpc/flowlogs/{vpc_name}"
        try:
            self.logs_client.create_log_group(logGroupName=log_group)
            self.logs_client.put_retention_policy(logGroupName=log_group, retentionInDays=90)
        except self.logs_client.exceptions.ResourceAlreadyExistsException:
            pass

        # IAM role for flow logs
        assume = json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "vpc-flow-logs.amazonaws.com"},
                           "Action": "sts:AssumeRole"}]
        })
        try:
            role = self.iam_client.create_role(
                RoleName=f"{vpc_name}-flow-logs-role",
                AssumeRolePolicyDocument=assume,
                Description="VPC Flow Logs delivery role",
            )["Role"]["Arn"]
            self.iam_client.attach_role_policy(
                RoleName=f"{vpc_name}-flow-logs-role",
                PolicyArn="arn:aws:iam::aws:policy/CloudWatchLogsFullAccess",
            )
        except self.iam_client.exceptions.EntityAlreadyExistsException:
            role = self.iam_client.get_role(RoleName=f"{vpc_name}-flow-logs-role")["Role"]["Arn"]

        self.ec2_client.create_flow_logs(
            ResourceIds=[vpc_id],
            ResourceType="VPC",
            TrafficType="ALL",
            LogGroupName=log_group,
            DeliverLogsPermissionArn=role,
        )
        log.info("Flow logs enabled → %s", log_group)

    # ------------------------------------------------------------------
    # Teardown
    def teardown_vpc(self, vpc_id: str) -> None:
        """Delete a VPC and all associated resources (DESTRUCTIVE)."""
        log.warning("⚠ TEARDOWN: Deleting VPC %s and ALL resources", vpc_id)
        client = self.ec2_client

        # NAT Gateways
        nats = client.describe_nat_gateways(Filters=[{"Name": "vpc-id", "Values": [vpc_id]},
                                                      {"Name": "state", "Values": ["available"]}])
        for nat in nats["NatGateways"]:
            log.info("Deleting NAT %s", nat["NatGatewayId"])
            client.delete_nat_gateway(NatGatewayId=nat["NatGatewayId"])
        if nats["NatGateways"]:
            time.sleep(30)   # NAT deletion is async

        # Subnets
        for sn in client.describe_subnets(Filters=[{"Name": "vpc-id", "Values": [vpc_id]}])["Subnets"]:
            log.info("Deleting subnet %s", sn["SubnetId"])
            client.delete_subnet(SubnetId=sn["SubnetId"])

        # Route tables (non-main)
        for rt in client.describe_route_tables(Filters=[{"Name": "vpc-id", "Values": [vpc_id]}])["RouteTables"]:
            if not any(a.get("Main") for a in rt.get("Associations", [])):
                log.info("Deleting route table %s", rt["RouteTableId"])
                client.delete_route_table(RouteTableId=rt["RouteTableId"])

        # Security groups (non-default)
        for sg in client.describe_security_groups(Filters=[{"Name": "vpc-id", "Values": [vpc_id]}])["SecurityGroups"]:
            if sg["GroupName"] != "default":
                log.info("Deleting SG %s", sg["GroupId"])
                try:
                    client.delete_security_group(GroupId=sg["GroupId"])
                except ClientError:
                    pass

        # IGW
        for igw in client.describe_internet_gateways(
                Filters=[{"Name": "attachment.vpc-id", "Values": [vpc_id]}])["InternetGateways"]:
            log.info("Detaching & deleting IGW %s", igw["InternetGatewayId"])
            client.detach_internet_gateway(InternetGatewayId=igw["InternetGatewayId"], VpcId=vpc_id)
            client.delete_internet_gateway(InternetGatewayId=igw["InternetGatewayId"])

        # VPC
        log.info("Deleting VPC %s", vpc_id)
        client.delete_vpc(VpcId=vpc_id)
        log.info("Teardown complete")

    # ------------------------------------------------------------------
    # Orchestrator
    def provision(self, cfg: VPCConfig) -> dict:
        """Full VPC provisioning orchestration. Returns dict of all resource IDs."""
        log.info("▶ Provisioning VPC: %s  CIDR: %s  Region: %s  dry_run=%s",
                 cfg.name, cfg.cidr, cfg.region, self.dry_run)

        vpc_id    = self.create_vpc(cfg)
        igw_id    = self.create_igw(vpc_id, cfg.name)
        subnet_ids = self.create_subnets(vpc_id, cfg.subnets)

        nat_id = None
        if cfg.enable_nat_gateway:
            pub_subnets = [s for s in cfg.subnets if s.public]
            if pub_subnets:
                nat_id = self.create_nat_gateway(
                    subnet_ids.get(pub_subnets[0].name, "subnet-dummy"), cfg.name)

        rt_ids = self.create_route_tables(vpc_id, igw_id, nat_id or "",
                                           subnet_ids, cfg.subnets, cfg.name)
        sg_ids = self.create_default_security_groups(vpc_id, cfg.name)

        if cfg.enable_s3_endpoint:
            self.create_vpc_endpoints(vpc_id, list(rt_ids.values()), cfg.name)
        if cfg.enable_flow_logs:
            self.create_flow_logs(vpc_id, cfg.name)

        summary = {
            "vpc_id":          vpc_id,
            "igw_id":          igw_id,
            "nat_id":          nat_id,
            "subnet_ids":      subnet_ids,
            "route_table_ids": rt_ids,
            "security_groups": sg_ids,
        }
        log.info("✅ VPC provisioning complete:\n%s", json.dumps(summary, indent=2))
        return summary


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def main():
    parser = argparse.ArgumentParser(description="AWS VPC Provisioner")
    parser.add_argument("--name",     help="VPC name")
    parser.add_argument("--cidr",     default="10.0.0.0/16", help="VPC CIDR block")
    parser.add_argument("--region",   default="us-east-1")
    parser.add_argument("--config",   help="YAML config file")
    parser.add_argument("--teardown", action="store_true", help="Delete VPC (DESTRUCTIVE)")
    parser.add_argument("--vpc-id",   help="VPC ID for teardown")
    parser.add_argument("--dry-run",  action="store_true", help="Plan without creating resources")
    parser.add_argument("--output",   default="vpc_resources.json", help="Write resource IDs to JSON")
    args = parser.parse_args()

    provisioner = VPCProvisioner(region=args.region, dry_run=args.dry_run)

    if args.teardown:
        if not args.vpc_id:
            parser.error("--vpc-id required for teardown")
        provisioner.teardown_vpc(args.vpc_id)
        return

    if args.config:
        cfg = VPCConfig.from_yaml(args.config)
    elif args.name:
        cfg = VPCConfig.default_three_tier(args.name, args.cidr, args.region)
    else:
        parser.error("Provide --name or --config")

    summary = provisioner.provision(cfg)
    Path(args.output).write_text(json.dumps(summary, indent=2))
    log.info("Resource IDs written to %s", args.output)


if __name__ == "__main__":
    main()
