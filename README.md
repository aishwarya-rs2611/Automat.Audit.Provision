# 🌐 Network Automation Portfolio

> Python scripts for automated router configuration, compliance auditing,
> and AWS VPC provisioning using Boto3 and Netmiko.

---

## 📁 Repository Structure

```
.
├── router_config.py        # SSH-based router configuration automation
├── router_audit.py         # CIS Benchmark compliance auditor for routers
├── vpc_provision.py        # AWS VPC full-stack provisioner (Boto3)
├── vpc_audit.py            # AWS VPC security & compliance auditor
├── network_inventory.py    # Unified router + AWS inventory collector
├── examples/
│   ├── routers.yaml        # Sample router inventory
│   └── vpc_config.yaml     # Sample VPC configuration
└── requirements.txt
```

---

## 🚀 Quick Start

```bash
pip install -r requirements.txt
export ROUTER_PASS="your_ssh_password"
export AWS_PROFILE="your_aws_profile"    # or use env vars AWS_ACCESS_KEY_ID etc.
```

---

## 🔧 Scripts

### `router_config.py` — Router Configuration Automation

Automates Cisco IOS / Juniper JunOS / Arista EOS configuration over SSH via **Netmiko**.

**Features:**
- Push CIS security baseline (SSH v2, no Telnet, password encryption, AAA, NTP, SNMP v3)
- Deploy management ACLs
- Backup running configuration to timestamped files
- Rollback from saved backups
- Multi-device inventory support (YAML)

```bash
# Push baseline to a single device
python router_config.py --host 192.168.1.1 --vendor cisco_ios --action baseline

# Deploy management ACL
python router_config.py --host 192.168.1.1 --action push_acl

# Backup all devices in inventory
python router_config.py --inventory examples/routers.yaml --action backup

# Rollback a device
python router_config.py --host 192.168.1.1 --action rollback --backup-file backups/192.168.1.1_1710000000.cfg
```

---

### `router_audit.py` — Router Compliance Auditor

Checks router configurations against **14 CIS-aligned security controls**.

| Check ID | Title | Severity |
|----------|-------|----------|
| AUTH-001 | SSH version 2 enforced | CRITICAL |
| AUTH-002 | Telnet disabled on VTY lines | CRITICAL |
| AUTH-003 | Password encryption service | HIGH |
| AUTH-004 | Enable secret (not password) | HIGH |
| NET-001  | IP source routing disabled | HIGH |
| NET-002  | CDP disabled globally | MEDIUM |
| SNMP-001 | No default SNMP communities | CRITICAL |
| SNMP-002 | SNMPv3 enforced | HIGH |
| LOG-001  | Remote syslog configured | MEDIUM |
| HTTP-001 | HTTP server disabled | HIGH |
| AAA-001  | AAA new-model enabled | HIGH |

**Output formats:** text (terminal), JSON, HTML report

```bash
# Audit a live device
python router_audit.py --host 192.168.1.1 --vendor cisco_ios --report-format html

# Audit from a saved config file (offline/demo mode)
python router_audit.py --config-file backups/router1.cfg --report-format all

# Audit entire fleet
python router_audit.py --inventory examples/routers.yaml --report-format json
```

---

### `vpc_provision.py` — AWS VPC Provisioner

Provisions a **production-ready, 3-tier VPC** on AWS with a single command.

**Resources created:**
- VPC with custom CIDR + DNS resolution
- Public / Private / Data subnets across 3 AZs
- Internet Gateway (IGW)
- NAT Gateway with Elastic IP
- Per-AZ route tables with HA routing
- Security groups (bastion, app tier, data tier)
- S3 VPC Gateway endpoint
- VPC Flow Logs → CloudWatch Logs (90-day retention)
- IAM role for flow log delivery

```bash
# Provision a 3-tier VPC (standard layout auto-generated)
python vpc_provision.py --name prod-vpc --cidr 10.0.0.0/16 --region us-east-1

# Provision from YAML config
python vpc_provision.py --config examples/vpc_config.yaml

# Dry run — show what would be created
python vpc_provision.py --name staging-vpc --cidr 10.1.0.0/16 --dry-run

# Teardown a VPC and all resources (DESTRUCTIVE)
python vpc_provision.py --teardown --vpc-id vpc-0abc1234def567890
```

---

### `vpc_audit.py` — AWS VPC Security Auditor

Scans AWS networking resources against **CIS AWS Foundations Benchmark** rules.

| Check ID | Title | Severity |
|----------|-------|----------|
| SG-001   | SSH open to 0.0.0.0/0 | CRITICAL |
| SG-002   | RDP open to 0.0.0.0/0 | CRITICAL |
| SG-003   | Default SG has active rules | HIGH |
| VPC-001  | Flow Logs enabled | MEDIUM |
| VPC-002  | Default VPC exists | LOW |
| VPC-003  | NACL allows all inbound | HIGH |
| RT-001   | Private subnet routes to IGW | CRITICAL |
| EP-001   | S3 VPC endpoint missing | MEDIUM |

```bash
# Audit all VPCs in a region
python vpc_audit.py --region us-east-1 --format all

# Audit a specific VPC
python vpc_audit.py --region us-east-1 --vpc-id vpc-0abc1234 --format html

# Audit all enabled regions
python vpc_audit.py --all-regions --format json --output ./reports/
```

---

### `network_inventory.py` — Unified Inventory Collector

Collects router and AWS VPC inventory into a single normalized dataset.

```bash
# Collect everything
python network_inventory.py --mode all --inventory examples/routers.yaml --region us-east-1

# AWS only
python network_inventory.py --mode aws --region eu-west-1 --format csv

# Routers only
python network_inventory.py --mode routers --inventory examples/routers.yaml
```

---

## 📋 Example Inventory File (`routers.yaml`)

```yaml
devices:
  - host: 192.168.1.1
    username: admin
    password: ""           # use ROUTER_PASS env var
    vendor: cisco_ios
    secret: ""
  - host: 192.168.1.2
    username: admin
    vendor: cisco_xe
```

## 📋 Example VPC Config (`vpc_config.yaml`)

```yaml
name: prod-vpc
cidr: 10.0.0.0/16
region: us-east-1
enable_nat_gateway: true
enable_flow_logs: true
enable_s3_endpoint: true
tags:
  Environment: production
  Team: platform
subnets:
  - name: prod-public-a
    cidr: 10.0.1.0/24
    az: us-east-1a
    public: true
    type: public
  - name: prod-private-a
    cidr: 10.0.11.0/24
    az: us-east-1a
    type: private
  - name: prod-data-a
    cidr: 10.0.21.0/24
    az: us-east-1a
    type: data
```

---

## 📦 Requirements

```
netmiko>=4.3.0
boto3>=1.34.0
pyyaml>=6.0.1
botocore>=1.34.0
```

---

## 🔐 Security Notes

- SSH credentials are never hardcoded — use environment variables or a secrets manager
- AWS credentials follow standard boto3 credential chain (IAM roles, profiles, env vars)
- All scripts use `--dry-run` flags where destructive actions are possible
- Teardown operations require explicit `--teardown` flag + `--vpc-id`

---

## 📄 License

MIT License — free to use, modify, and distribute.
