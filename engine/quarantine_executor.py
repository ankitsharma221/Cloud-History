"""Real AWS actions for reversible quarantine and rollback.

This is the only module that writes to AWS. It never terminates or deletes
anything: it takes a backup snapshot, swaps the instance onto a deny-all
security group, and stops it. Rollback restores the original security groups
and state. Snapshots are always kept.
"""

import logging
from typing import Any, Dict, List

import boto3

from engine.models import Resource, ResourceType

logger = logging.getLogger(__name__)

QUARANTINE_SG_NAME = "archaeologist-quarantine-deny-all"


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
            return found[0]["GroupId"]

        sg_id = self.ec2.create_security_group(
            GroupName=QUARANTINE_SG_NAME,
            Description="Cloud Resource Archaeologist quarantine: no inbound, no outbound",
            VpcId=vpc_id,
        )["GroupId"]
        # New security groups allow all outbound by default; remove it for a true deny-all.
        try:
            self.ec2.revoke_security_group_egress(
                GroupId=sg_id,
                IpPermissions=[{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}],
            )
        except Exception as e:
            raise QuarantineError(f"Could not remove outbound rules from quarantine group {sg_id}: {e}") from e
        return sg_id

    def _quarantine_instance(self, instance_id: str, quarantine_id: str) -> Dict[str, Any]:
        try:
            reservations = self.ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
            inst = reservations[0]["Instances"][0]
        except Exception as e:
            raise QuarantineError(f"Could not read instance {instance_id}: {e}") from e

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

        # Step 1: backup. Nothing is changed until every snapshot request has succeeded.
        snapshot_ids = [self._snapshot_volume(v, quarantine_id) for v in volume_ids]
        actions = [f"Backup snapshot created: {s}" for s in snapshot_ids]

        # Step 2: isolate. Step 3: stop. If either fails, put the security groups back.
        sg_swapped = False
        try:
            quarantine_sg = self._get_or_create_quarantine_sg(vpc_id)
            self.ec2.modify_instance_attribute(InstanceId=instance_id, Groups=[quarantine_sg])
            sg_swapped = True
            actions.append(f"Network isolated: security groups replaced with deny-all {quarantine_sg}")

            if previous["instance_state"] in ("running", "pending"):
                self.ec2.stop_instances(InstanceIds=[instance_id])
                actions.append("Instance stop requested (compute billing ends once stopped)")
            else:
                actions.append(f"Instance already '{previous['instance_state']}'; no stop needed")
        except Exception as e:
            if sg_swapped:
                try:
                    self.ec2.modify_instance_attribute(
                        InstanceId=instance_id, Groups=previous["security_group_ids"]
                    )
                except Exception:
                    logger.error("Could not restore security groups for %s after failed quarantine", instance_id)
            raise QuarantineError(f"Quarantine of {instance_id} failed and was reverted: {e}") from e

        return {
            "mode": "live",
            "resource_type": ResourceType.EC2_INSTANCE.value,
            "snapshot_ids": snapshot_ids,
            "quarantine_sg_id": quarantine_sg,
            "previous": previous,
            "actions": actions,
        }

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
            if previous["instance_state"] in ("running", "pending"):
                self.ec2.start_instances(InstanceIds=[resource_id])
                actions.append("Instance start requested")
            else:
                actions.append(f"Instance was '{previous['instance_state']}' before quarantine; left as is")
        except Exception as e:
            raise QuarantineError(f"Rollback of {resource_id} failed: {e}") from e
        actions.append("Backup snapshots kept for safety")
        return actions
