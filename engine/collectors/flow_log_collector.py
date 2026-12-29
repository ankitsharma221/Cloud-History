"""Reads VPC Flow Logs: who tried to reach a server, and what those addresses are."""

import json
import os
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from engine.knock_check import REQUIRED_FIELDS, FlowRecord, Source, log_fields, parse_record
from engine.live_mode import LiveDataError

# A page holds up to 1 MB of log lines. Beyond this the check says it could not read everything.
MAX_LOG_PAGES = 30
MAX_FILTER_VALUES = 200
SEED_DIR = Path(__file__).resolve().parent.parent.parent / "db" / "seed_data"


class FlowLogCollector:
    """Finds and reads the flow log that covers one server's network interface. Read-only."""

    def __init__(self, region_name: Optional[str] = None, ec2_client=None, logs_client=None):
        region = region_name or os.getenv("AWS_REGION", "ap-south-1")
        self.ec2 = ec2_client or boto3.client("ec2", region_name=region)
        self.logs = logs_client or boto3.client("logs", region_name=region)

    def find_flow_log(self, network: Dict[str, Any]) -> Tuple[Optional[Dict[str, Any]], str]:
        """The usable flow log for a server, or None and the reason in plain words."""
        ids = [network[k] for k in ("interface_id", "subnet_id", "vpc_id") if network.get(k)]
        try:
            flow_logs = self.ec2.describe_flow_logs(Filter=[{"Name": "resource-id", "Values": ids}])["FlowLogs"]
        except (BotoCoreError, ClientError) as e:
            raise LiveDataError(f"Could not read the network log settings from AWS: {e}") from e

        reason = "Network logs (VPC Flow Logs) are not turned on for this server."
        for flow_log in flow_logs:
            if flow_log.get("FlowLogStatus") != "ACTIVE":
                continue
            if flow_log.get("LogDestinationType", "cloud-watch-logs") != "cloud-watch-logs":
                reason = "The network logs are not sent to CloudWatch Logs, the only place this check can read."
            elif flow_log.get("TrafficType") != "ALL":
                reason = f"The network logs record only {flow_log.get('TrafficType')} traffic. This check needs ALL."
            elif flow_log.get("DeliverLogsStatus") == "FAILED":
                reason = f"AWS cannot deliver the network logs: {flow_log.get('DeliverLogsErrorMessage', 'unknown error')}."
            elif not REQUIRED_FIELDS <= set(log_fields(flow_log.get("LogFormat", ""))):
                reason = "The network logs use a custom format without all the fields this check needs."
            else:
                return flow_log, "Network logs are on."
        return None, reason

    def check_ready(self, instance_id: str) -> Tuple[bool, str]:
        """Whether knocks on this server can be seen, checked before anything is changed."""
        try:
            inst = self.ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]
        except (BotoCoreError, ClientError, IndexError) as e:
            raise LiveDataError(f"Could not read server {instance_id} from AWS: {e}") from e
        interfaces = inst.get("NetworkInterfaces") or [{}]
        flow_log, message = self.find_flow_log({
            "interface_id": interfaces[0].get("NetworkInterfaceId"),
            "subnet_id": inst.get("SubnetId"),
            "vpc_id": inst.get("VpcId"),
        })
        return flow_log is not None, message

    def read_records(self, flow_log: Dict[str, Any], interface_id: str, since: datetime) -> Tuple[List[FlowRecord], bool]:
        """All records of one network interface since a time, and whether the reading was cut short."""
        fields = log_fields(flow_log["LogFormat"])
        query = {
            "logGroupName": flow_log["LogGroupName"],
            "logStreamNamePrefix": interface_id,
            "startTime": int((since - timedelta(minutes=10)).timestamp() * 1000),
        }
        records: List[FlowRecord] = []
        try:
            for number, page in enumerate(self.logs.get_paginator("filter_log_events").paginate(**query)):
                if number == MAX_LOG_PAGES:
                    return records, True
                parsed = (parse_record(event["message"], fields) for event in page["events"])
                records.extend(r for r in parsed if r)
        except (BotoCoreError, ClientError) as e:
            raise LiveDataError(f"Could not read the network logs from AWS: {e}") from e
        return records, False

    def find_sources(self, vpc_id: str, addresses: Set[str]) -> Dict[str, Source]:
        """Names of the servers, load balancers and other AWS parts behind private addresses."""
        found: Dict[str, Source] = {}
        wanted = sorted(addresses)
        try:
            for i in range(0, len(wanted), MAX_FILTER_VALUES):
                interfaces = self.ec2.describe_network_interfaces(Filters=[
                    {"Name": "vpc-id", "Values": [vpc_id]},
                    {"Name": "addresses.private-ip-address", "Values": wanted[i:i + MAX_FILTER_VALUES]},
                ])["NetworkInterfaces"]
                names = self._instance_names(interfaces)
                for interface in interfaces:
                    instance_id = (interface.get("Attachment") or {}).get("InstanceId")
                    name = (
                        names.get(instance_id) or instance_id or interface.get("Description")
                        or interface["NetworkInterfaceId"]
                    )
                    source = Source(name=name, group_ids=[g["GroupId"] for g in interface.get("Groups", [])])
                    for ip in interface.get("PrivateIpAddresses", []):
                        if ip["PrivateIpAddress"] in addresses:
                            found[ip["PrivateIpAddress"]] = source
        except (BotoCoreError, ClientError) as e:
            raise LiveDataError(f"Could not read who the network addresses belong to: {e}") from e
        return found

    def _instance_names(self, interfaces: List[Dict[str, Any]]) -> Dict[str, str]:
        ids = {(i.get("Attachment") or {}).get("InstanceId") for i in interfaces} - {None}
        if not ids:
            return {}
        names: Dict[str, str] = {}
        for reservation in self.ec2.describe_instances(InstanceIds=sorted(ids))["Reservations"]:
            for inst in reservation["Instances"]:
                tags = {t["Key"]: t["Value"] for t in inst.get("Tags", [])}
                if tags.get("Name"):
                    names[inst["InstanceId"]] = f"{tags['Name']} ({inst['InstanceId']})"
        return names


class SampleFlowLogs:
    """Made-up flow logs for sandbox mode, written as if the whole watch period had passed."""

    def __init__(self):
        self.data = json.loads((SEED_DIR / "flow_logs.json").read_text(encoding="utf-8"))

    def records(self, instance_id: str, server_ip: str, isolated_at: datetime, watch_until: datetime) -> List[FlowRecord]:
        records: List[FlowRecord] = []
        hours = int((watch_until - isolated_at).total_seconds() // 3600)
        for hour in range(hours):
            start = isolated_at + timedelta(hours=hour, minutes=5)
            times = {"start": start, "end": start + timedelta(minutes=10)}
            records.append(FlowRecord(log_status="NODATA", **times))
            for t in self.data["traffic"].get(instance_id, []):
                if hour >= t["first_hour"] and (hour - t["first_hour"]) % t["every_hours"] == 0:
                    records.append(FlowRecord(
                        log_status="OK", src=t.get("src", server_ip), dst=t.get("dst", server_ip),
                        src_port=t["src_port"], dst_port=t["dst_port"], protocol=6, accepted=False, **times,
                    ))
        return records

    def find_sources(self, addresses: Set[str]) -> Dict[str, Source]:
        return {ip: Source(**s) for ip, s in self.data["sources"].items() if ip in addresses}

    @staticmethod
    def old_rules(security_group_ids: List[str]) -> List[Dict[str, Any]]:
        """The sample security groups' inbound rules, in the same shape AWS returns them."""
        groups = json.loads((SEED_DIR / "security_groups.json").read_text(encoding="utf-8"))
        rules = []
        for group in groups:
            if group["id"] not in security_group_ids:
                continue
            for r in group["details"].get("ingress_rules", []):
                rule: Dict[str, Any] = {
                    "IpProtocol": r["protocol"], "FromPort": r["from_port"], "ToPort": r["to_port"],
                }
                if r["source"].startswith("sg-"):
                    rule["UserIdGroupPairs"] = [{"GroupId": r["source"]}]
                else:
                    rule["IpRanges"] = [{"CidrIp": r["source"]}]
                rules.append(rule)
        return rules
