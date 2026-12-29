"""Real AWS actions for reversible quarantine and rollback.

This is the only module that writes to AWS. It never terminates or deletes
anything. Retiring a server takes two separate steps:

1. quarantine(): back it up and swap it onto a deny-all security group. It keeps
   running, so the network logs can show who still tries to reach it.
2. stop(): stop it, once the "Who is knocking?" check has been reviewed.

Rollback restores the original security groups and state at any point.
Snapshots are always kept.
"""

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

import boto3

from engine.models import Resource, ResourceType

QUARANTINE_SG_NAME = "archaeologist-quarantine-deny-all"
RUNNING_STATES = ("running", "pending")


class QuarantineError(Exception):
    """Raised when a quarantine or rollback step cannot be completed safely."""


class QuarantineExecutor:
    """Performs snapshot, isolation, stop, and rollback against a live AWS account."""

    def __init__(self, region_name: str, ec2_client=None):
        self.region_name = region_name
        self.ec2 = ec2_client or boto3.client("ec2", region_name=region_name)

    # ── Quarantine ───────────────────────────────────────────────────────────

    def quarantine(self, resource: Resource, quarantine_id: str) -> Dict[str, Any]:
        """Back up and isolate a resource. Returns the state needed for rollback."""
        if resource.resource_type == ResourceType.EC2_INSTANCE:
            return self._quarantine_instance(resource.id, quarantine_id)
        if resource.resource_type == ResourceType.EBS_VOLUME:
            return self._quarantine_volume(resource.id, quarantine_id)
        raise QuarantineError(
            f"Live quarantine is not supported for '{resource.resource_type.value}'. "
            "Only EC2 instances and EBS volumes can be quarantined."
        )

    def _snapshot_volume(self, volume_id: str, quarantine_id: str) -> str:
        try:
            snap = self.ec2.create_snapshot(
                VolumeId=volume_id,
                Description=f"Archaeologist pre-quarantine backup ({quarantine_id})",
                TagSpecifications=[{
                    "ResourceType": "snapshot",
                    "Tags": [{"Key": "archaeologist-quarantine", "Value": quarantine_id}],
                }],
            )
        except Exception as e:
            raise QuarantineError(f"Snapshot of {volume_id} failed: {e}") from e
        return snap["SnapshotId"]

    def _quarantine_volume(self, volume_id: str, quarantine_id: str) -> Dict[str, Any]:
        snapshot_id = self._snapshot_volume(volume_id, quarantine_id)
        return {
            "mode": "live",
            "resource_type": ResourceType.EBS_VOLUME.value,
            "snapshot_ids": [snapshot_id],
            "actions": [
                f"Backup snapshot created: {snapshot_id}",
                "EBS volumes have no network to isolate. Volume left in place and NOT deleted.",
            ],
        }

    def _get_or_create_quarantine_sg(self, vpc_id: str) -> str:
        found = self.ec2.describe_security_groups(
            Filters=[
                {"Name": "group-name", "Values": [QUARANTINE_SG_NAME]},
                {"Name": "vpc-id", "Values": [vpc_id]},
            ]
        )["SecurityGroups"]
        if found:
            group = found[0]
            if group["IpPermissions"] or group["IpPermissionsEgress"]:
                raise QuarantineError(
                    f"Security group {group['GroupId']} should block everything, but someone added rules to it. "
                    "Remove its rules and try again."
                )
            return group["GroupId"]

        sg_id = self.ec2.create_security_group(
            GroupName=QUARANTINE_SG_NAME,
            Description="Cloud Resource Archaeologist quarantine: no inbound, no outbound",
            VpcId=vpc_id,
        )["GroupId"]
        # New security groups allow all outbound by default, on IPv4 and, in some VPCs, also on IPv6.
        # Remove whatever is there for a true deny-all.
        try:
            egress = self._outbound_rules(sg_id)
            if egress:
                self.ec2.revoke_security_group_egress(GroupId=sg_id, IpPermissions=egress)
            left_over = self._outbound_rules(sg_id)
        except Exception as e:
            raise QuarantineError(f"Could not remove outbound rules from quarantine group {sg_id}: {e}") from e
        if left_over:
            raise QuarantineError(f"Quarantine group {sg_id} still allows outbound traffic, so it cannot isolate a server.")
        return sg_id

    def _outbound_rules(self, sg_id: str) -> List[Dict[str, Any]]:
        return self.ec2.describe_security_groups(GroupIds=[sg_id])["SecurityGroups"][0]["IpPermissionsEgress"]

    def _read_instance(self, instance_id: str) -> Dict[str, Any]:
        try:
            return self.ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]
        except Exception as e:
            raise QuarantineError(f"Could not read instance {instance_id}: {e}") from e

    def _quarantine_instance(self, instance_id: str, quarantine_id: str) -> Dict[str, Any]:
        inst = self._read_instance(instance_id)

        vpc_id = inst.get("VpcId")
        if not vpc_id:
            raise QuarantineError(f"Instance {instance_id} is not in a VPC; cannot isolate it.")

        previous = {
            "instance_state": inst["State"]["Name"],
            "security_group_ids": [g["GroupId"] for g in inst.get("SecurityGroups", [])],
            "vpc_id": vpc_id,
        }
        volume_ids: List[str] = [
            m["Ebs"]["VolumeId"] for m in inst.get("BlockDeviceMappings", []) if "Ebs" in m
        ]
        if not volume_ids:
            raise QuarantineError(
                f"Instance {instance_id} has no EBS volumes, so no backup is possible. Quarantine aborted."
            )

        # Read the old firewall rules first. The knocking check uses them to tell real users from noise.
        try:
            old_groups = self.ec2.describe_security_groups(GroupIds=previous["security_group_ids"])["SecurityGroups"]
        except Exception as e:
            raise QuarantineError(f"Could not read the security groups of {instance_id}: {e}") from e

        # Step 1: backup. Nothing is changed until every snapshot request has succeeded.
        snapshot_ids = [self._snapshot_volume(v, quarantine_id) for v in volume_ids]
        actions = [f"Backup snapshot created: {s}" for s in snapshot_ids]

        # Step 2: isolate. This is one AWS call, so a failure leaves the old security groups in place.
        try:
            quarantine_sg = self._get_or_create_quarantine_sg(vpc_id)
            self.ec2.modify_instance_attribute(InstanceId=instance_id, Groups=[quarantine_sg])
        except Exception as e:
            raise QuarantineError(f"Quarantine of {instance_id} failed, its network was not changed: {e}") from e
        isolated_at = datetime.now(timezone.utc)
        actions.append(f"Network isolated: security groups replaced with deny-all {quarantine_sg}")
        if previous["instance_state"] in RUNNING_STATES:
            actions.append("Instance left running so the network logs can show who still tries to reach it")
        else:
            actions.append(f"Instance was already '{previous['instance_state']}'")

        interface = (inst.get("NetworkInterfaces") or [{}])[0]
        return {
            "mode": "live",
            "resource_type": ResourceType.EC2_INSTANCE.value,
            "snapshot_ids": snapshot_ids,
            "quarantine_sg_id": quarantine_sg,
            "previous": previous,
            "network": {
                "interface_id": interface.get("NetworkInterfaceId"),
                "subnet_id": inst.get("SubnetId"),
                "vpc_id": vpc_id,
                "ips": [ip["PrivateIpAddress"] for ip in interface.get("PrivateIpAddresses", [])]
                + [ip["Ipv6Address"] for ip in interface.get("Ipv6Addresses", [])],
                "old_rules": [rule for group in old_groups for rule in group["IpPermissions"]],
                "isolated_at": isolated_at.isoformat(),
            },
            "actions": actions,
        }

    # ── Stop ─────────────────────────────────────────────────────────────────

    def isolation_problem(self, instance_id: str, aws_state: Dict[str, Any]) -> Optional[str]:
        """Why the server is no longer cut off and running, or None if it still is."""
        inst = self._read_instance(instance_id)
        if [g["GroupId"] for g in inst.get("SecurityGroups", [])] != [aws_state["quarantine_sg_id"]]:
            return "Someone changed the server's security groups, so its network is no longer cut."
        try:
            group = self.ec2.describe_security_groups(GroupIds=[aws_state["quarantine_sg_id"]])["SecurityGroups"][0]
        except Exception as e:
            raise QuarantineError(f"Could not read the quarantine security group: {e}") from e
        if group["IpPermissions"] or group["IpPermissionsEgress"]:
            return "Someone added rules to the quarantine security group, so the network is no longer fully cut."
        if inst["State"]["Name"] not in RUNNING_STATES:
            return f"The server is '{inst['State']['Name']}'. Only a running server can show who is knocking."
        return None

    def stop(self, instance_id: str) -> List[str]:
        """Stop an isolated server. Its disks and snapshots are kept."""
        try:
            self.ec2.stop_instances(InstanceIds=[instance_id])
        except Exception as e:
            raise QuarantineError(f"Stopping {instance_id} failed. It is still isolated and running: {e}") from e
        return ["Instance stop requested (compute billing ends once stopped)"]

    # ── Rollback ─────────────────────────────────────────────────────────────

    def rollback(self, resource_id: str, aws_state: Dict[str, Any]) -> List[str]:
        """Restore the saved security groups and instance state. Snapshots are kept."""
        if aws_state.get("resource_type") != ResourceType.EC2_INSTANCE.value:
            return ["Nothing to restore in AWS (volume was never modified). Snapshots kept."]

        previous = aws_state["previous"]
        actions: List[str] = []
        try:
            self.ec2.modify_instance_attribute(
                InstanceId=resource_id, Groups=previous["security_group_ids"]
            )
            actions.append(f"Security groups restored: {', '.join(previous['security_group_ids'])}")
            if previous["instance_state"] in RUNNING_STATES:
                self.ec2.start_instances(InstanceIds=[resource_id])
                actions.append("Instance start requested (no effect if it never stopped)")
            else:
                actions.append(f"Instance was '{previous['instance_state']}' before quarantine; left as is")
        except Exception as e:
            raise QuarantineError(f"Rollback of {resource_id} failed: {e}") from e
        actions.append("Backup snapshots kept for safety")
        return actions
