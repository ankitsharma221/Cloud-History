"""AWS Collector for discovering EC2 instances, EBS volumes, and Security Groups."""

import json
import logging
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import List, Optional
import boto3
from botocore.exceptions import BotoCoreError, ClientError

from engine.live_mode import LiveDataError, is_live_mode
from engine.models import Resource, ResourceType, ResourceState

logger = logging.getLogger(__name__)


import os

# Estimated on-demand hourly pricing benchmarks for common EC2 instance types
EC2_HOURLY_ESTIMATES = {
    "t2.nano": 0.0058,
    "t2.micro": 0.0116,
    "t2.small": 0.0230,
    "t2.medium": 0.0464,
    "t3.nano": 0.0052,
    "t3.micro": 0.0104,
    "t3.small": 0.0208,
    "t3.medium": 0.0416,
    "t3.large": 0.0832,
    "m5.large": 0.0960,
    "m5.xlarge": 0.1920,
    "c5.large": 0.0850,
    "c5.xlarge": 0.1700,
    "c5.2xlarge": 0.3400,
}

# How far back to read CloudWatch CPU history when judging whether an instance is idle
CPU_LOOKBACK_DAYS = 14




def estimate_ec2_monthly_cost(instance_type: Optional[str]) -> float:
    """Calculate approximate monthly cost based on 730 monthly hours."""
    hourly = EC2_HOURLY_ESTIMATES.get(instance_type or "", 0.05)
    return round(hourly * 730.0, 2)


def parse_instance_state(name: Optional[str]) -> ResourceState:
    """Convert an EC2 state name. A name we do not know becomes UNKNOWN instead of an error."""
    try:
        return ResourceState((name or "").lower())
    except ValueError:
        logger.warning(f"Unrecognised EC2 instance state '{name}'")
        return ResourceState.UNKNOWN


class AWSCollector:
    """Discovers AWS resources from the live boto3 API, or from sample data in sandbox mode.

    Live mode never falls back to sample data: if AWS cannot be read it raises LiveDataError.
    """

    def __init__(self, region_name: Optional[str] = None, use_seed: Optional[bool] = None):
        self.region_name = region_name or os.getenv("AWS_REGION", "ap-south-1")
        self.use_seed = use_seed if use_seed is not None else not is_live_mode()
        self.seed_dir = Path(__file__).resolve().parent.parent.parent / "db" / "seed_data"

    def collect_all_resources(self) -> List[Resource]:
        """Collect all supported resources across EC2, EBS, and Security Groups."""
        resources: List[Resource] = []
        resources.extend(self.collect_ec2_instances())
        resources.extend(self.collect_ebs_volumes())
        resources.extend(self.collect_security_groups())
        return resources

    def collect_ec2_instances(self) -> List[Resource]:
        """Collect EC2 instances."""
        if not self.use_seed:
            try:
                ec2 = boto3.client("ec2", region_name=self.region_name)
                response = ec2.describe_instances()
                results = []
                for res in response.get("Reservations", []):
                    for inst in res.get("Instances", []):
                        tags = {t["Key"]: t["Value"] for t in inst.get("Tags", [])}
                        name = tags.get("Name", inst["InstanceId"])
                        # Real CPU history only. No data means "unknown", never "idle".
                        usage_details = {}
                        try:
                            cw = boto3.client("cloudwatch", region_name=self.region_name)
                            metric_res = cw.get_metric_data(
                                MetricDataQueries=[
                                    {
                                        "Id": "cpu",
                                        "MetricStat": {
                                            "Metric": {
                                                "Namespace": "AWS/EC2",
                                                "MetricName": "CPUUtilization",
                                                "Dimensions": [{"Name": "InstanceId", "Value": inst["InstanceId"]}],
                                            },
                                            "Period": 3600,
                                            "Stat": "Average",
                                        },
                                        "ReturnData": True,
                                    }
                                ],
                                StartTime=datetime.now(timezone.utc) - timedelta(days=CPU_LOOKBACK_DAYS),
                                EndTime=datetime.now(timezone.utc),
                            )
                            values = metric_res["MetricDataResults"][0].get("Values", [])
                            if values:
                                usage_details = {
                                    "cpu_utilization_avg_pct": round(float(sum(values) / len(values)), 2),
                                    "cpu_observed_hours": len(values),
                                }
                        except Exception as e:
                            logger.warning(f"CloudWatch CPU lookup failed for {inst['InstanceId']}: {e}")

                        results.append(
                            Resource(
                                id=inst["InstanceId"],
                                name=name,
                                resource_type=ResourceType.EC2_INSTANCE,
                                region=self.region_name,
                                created_at=inst.get("LaunchTime"),
                                tags=tags,
                                state=parse_instance_state(inst.get("State", {}).get("Name")),
                                cost_per_month=estimate_ec2_monthly_cost(inst.get("InstanceType")),
                                details={
                                    "instance_type": inst.get("InstanceType"),
                                    "private_ip": inst.get("PrivateIpAddress"),
                                    **usage_details,
                                },
                                dependencies=[sg["GroupId"] for sg in inst.get("SecurityGroups", [])]
                            )
                        )
                return results
            except (BotoCoreError, ClientError) as e:
                raise LiveDataError(f"Could not read EC2 instances from AWS ({self.region_name}): {e}") from e

        # Sample data (sandbox mode only)
        fpath = self.seed_dir / "ec2_instances.json"
        if fpath.exists():
            with open(fpath, "r", encoding="utf-8") as f:
                data = json.load(f)
                return [Resource(**item) for item in data]
        return []

    def collect_ebs_volumes(self) -> List[Resource]:
        """Collect EBS volumes."""
        if not self.use_seed:
            try:
                ec2 = boto3.client("ec2", region_name=self.region_name)
                response = ec2.describe_volumes()
                results = []
                for vol in response.get("Volumes", []):
                    tags = {t["Key"]: t["Value"] for t in vol.get("Tags", [])}
                    name = tags.get("Name", vol["VolumeId"])
                    attached_to = [att["InstanceId"] for att in vol.get("Attachments", [])]
                    state = ResourceState.IN_USE if attached_to else ResourceState.AVAILABLE
                    results.append(
                        Resource(
                            id=vol["VolumeId"],
                            name=name,
                            resource_type=ResourceType.EBS_VOLUME,
                            region=self.region_name,
                            created_at=vol.get("CreateTime"),
                            tags=tags,
                            state=state,
                            cost_per_month=float(vol.get("Size", 10)) * 0.10,
                            details={
                                "size_gb": vol.get("Size"),
                                "volume_type": vol.get("VolumeType"),
                            },
                            attached_to=attached_to
                        )
                    )
                return results
            except (BotoCoreError, ClientError) as e:
                raise LiveDataError(f"Could not read EBS volumes from AWS ({self.region_name}): {e}") from e

        # Sample data (sandbox mode only)
        fpath = self.seed_dir / "ebs_volumes.json"
        if fpath.exists():
            with open(fpath, "r", encoding="utf-8") as f:
                data = json.load(f)
                return [Resource(**item) for item in data]
        return []

    def collect_security_groups(self) -> List[Resource]:
        """Collect VPC Security Groups."""
        if not self.use_seed:
            try:
                ec2 = boto3.client("ec2", region_name=self.region_name)
                response = ec2.describe_security_groups()
                results = []
                for sg in response.get("SecurityGroups", []):
                    tags = {t["Key"]: t["Value"] for t in sg.get("Tags", [])}
                    name = tags.get("Name", sg.get("GroupName", sg["GroupId"]))
                    results.append(
                        Resource(
                            id=sg["GroupId"],
                            name=name,
                            resource_type=ResourceType.SECURITY_GROUP,
                            region=self.region_name,
                            tags=tags,
                            state=ResourceState.IN_USE,
                            cost_per_month=0.0,
                            details={
                                "vpc_id": sg.get("VpcId"),
                                "description": sg.get("Description"),
                                "ingress_rules": sg.get("IpPermissions", [])
                            }
                        )
                    )
                return results
            except (BotoCoreError, ClientError) as e:
                raise LiveDataError(f"Could not read security groups from AWS ({self.region_name}): {e}") from e

        # Sample data (sandbox mode only)
        fpath = self.seed_dir / "security_groups.json"
        if fpath.exists():
            with open(fpath, "r", encoding="utf-8") as f:
                data = json.load(f)
                return [Resource(**item) for item in data]
        return []
