"""Tests for the quarantine approval gate and the real AWS quarantine/rollback actions.

API tests run in simulation mode against seed data. AWS action tests run against moto (a fake AWS),
so they never touch a real account.
"""

import uuid

import boto3
import pytest
from moto import mock_aws

import api.main as api_main
from db.database import load_seed_data
from engine.models import Resource, ResourceState, ResourceType
from engine.quarantine_executor import QUARANTINE_SG_NAME, QuarantineError, QuarantineExecutor
from tests.helpers import signed_in_client

client = signed_in_client()

LOW_RISK_ID = "vol-04d5e6f7a8b9c0d1e"
HIGH_RISK_ID = "i-0a1b2c3d4e5f67890"
BLOCKED_ID = "vol-02b3c4d5e6f7a8b9c"


@pytest.fixture(autouse=True)
def clean_state():
    """Start every test from the seed data with no leftover quarantines."""
    load_seed_data(force_reload=True)
    yield
    load_seed_data(force_reload=True)


def _quarantine(resource_id, **overrides):
    body = {"watch_period_days": 7}
    body.update(overrides)
    return client.post(f"/resources/{resource_id}/quarantine", json=body)


# ── Approval gate ────────────────────────────────────────────────────────────

def test_blocked_resource_is_refused_even_with_acknowledgement():
    res = _quarantine(BLOCKED_ID, acknowledge_high_risk=True)
    assert res.status_code == 409
    assert "BLOCKED" in res.json()["detail"]


def test_high_risk_resource_is_refused_without_acknowledgement():
    res = _quarantine(HIGH_RISK_ID)
    assert res.status_code == 409
    assert "HIGH_RISK" in res.json()["detail"]


def test_high_risk_resource_is_allowed_with_acknowledgement():
    res = _quarantine(HIGH_RISK_ID, acknowledge_high_risk=True)
    assert res.status_code == 200
    assert res.json()["status"] == "watching"


def test_approver_is_the_signed_in_user_whatever_the_request_says():
    assert _quarantine(LOW_RISK_ID, approved_by="the-boss@company.com").status_code == 200
    workflow = client.get(f"/resources/{LOW_RISK_ID}/audit").json()["quarantine_workflows"][0]
    assert workflow["approved_by"] == client.get("/me").json()["email"]


def test_unknown_resource_returns_404():
    assert _quarantine("i-doesnotexist").status_code == 404


def test_cannot_quarantine_twice():
    assert _quarantine(LOW_RISK_ID).status_code == 200
    second = _quarantine(LOW_RISK_ID)
    assert second.status_code == 409
    assert "already in quarantine" in second.json()["detail"]


def test_protected_tag_blocks_quarantine(monkeypatch):
    original = api_main.linker.get_linked_resource_by_id

    def tagged(resource_id):
        linked = original(resource_id)
        linked.resource.tags[api_main.PROTECTED_TAG] = "true"
        return linked

    monkeypatch.setattr(api_main.linker, "get_linked_resource_by_id", tagged)
    res = _quarantine(LOW_RISK_ID)
    assert res.status_code == 409
    assert api_main.PROTECTED_TAG in res.json()["detail"]


def test_rollback_without_active_quarantine_is_refused():
    res = client.post(f"/resources/{LOW_RISK_ID}/rollback", json={"reason": "nothing to undo"})
    assert res.status_code == 400


# ── Simulation vs live mode ──────────────────────────────────────────────────

def test_default_mode_is_labelled_simulation_and_snapshot_is_not_real():
    data = _quarantine(LOW_RISK_ID).json()
    assert data["mode"] == "simulation"
    assert data["snapshot_id"].startswith("simulated-")
    assert "SIMULATION" in data["message"]


def test_live_mode_calls_executor_and_rollback_restores(monkeypatch):
    calls = {}

    class FakeExecutor:
        def __init__(self, region_name):
            calls["region"] = region_name

        def quarantine(self, resource, quarantine_id):
            calls["quarantined"] = resource.id
            return {
                "mode": "live",
                "resource_type": "ebs_volume",
                "snapshot_ids": ["snap-aaa", "snap-bbb"],
                "actions": ["Backup snapshot created: snap-aaa"],
            }

        def rollback(self, resource_id, aws_state):
            calls["rolled_back"] = resource_id
            return ["Nothing to restore"]

    monkeypatch.setattr(api_main, "_is_live_mode", lambda: True)
    monkeypatch.setattr(api_main, "QuarantineExecutor", FakeExecutor)

    data = _quarantine(LOW_RISK_ID).json()
    assert data["mode"] == "live"
    assert data["snapshot_id"] == "snap-aaa,snap-bbb"
    assert calls["quarantined"] == LOW_RISK_ID

    rb = client.post(f"/resources/{LOW_RISK_ID}/rollback", json={"reason": "test"})
    assert rb.status_code == 200
    assert calls["rolled_back"] == LOW_RISK_ID
    assert rb.json()["mode"] == "live"
    assert rb.json()["actions_taken"] == ["Nothing to restore"]


def test_simulation_rollback_says_nothing_changed_in_aws():
    assert _quarantine(LOW_RISK_ID).status_code == 200
    rb = client.post(f"/resources/{LOW_RISK_ID}/rollback", json={"reason": "test"}).json()
    assert rb["mode"] == "simulation"
    assert rb["actions_taken"] == ["SIMULATION: no AWS changes to undo"]


def test_failed_live_quarantine_returns_502_and_records_nothing(monkeypatch):
    class FailingExecutor:
        def __init__(self, region_name):
            pass

        def quarantine(self, resource, quarantine_id):
            raise QuarantineError("snapshot failed")

    monkeypatch.setattr(api_main, "_is_live_mode", lambda: True)
    monkeypatch.setattr(api_main, "QuarantineExecutor", FailingExecutor)

    res = _quarantine(LOW_RISK_ID)
    assert res.status_code == 502
    audit = client.get(f"/resources/{LOW_RISK_ID}/audit").json()
    assert audit["quarantine_workflows"] == []


# ── Real AWS actions (against moto) ──────────────────────────────────────────

@pytest.fixture
def aws(monkeypatch):
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    with mock_aws():
        yield boto3.client("ec2", region_name="us-east-1")


def _launch_instance(ec2):
    ami = ec2.describe_images(Owners=["amazon"])["Images"][0]["ImageId"]
    vpc = ec2.describe_vpcs()["Vpcs"][0]["VpcId"]
    subnet = ec2.describe_subnets(Filters=[{"Name": "vpc-id", "Values": [vpc]}])["Subnets"][0]["SubnetId"]
    sg = ec2.create_security_group(GroupName=f"app-sg-{uuid.uuid4().hex[:6]}", Description="app", VpcId=vpc)["GroupId"]
    inst = ec2.run_instances(
        ImageId=ami, MinCount=1, MaxCount=1, SubnetId=subnet, SecurityGroupIds=[sg]
    )["Instances"][0]["InstanceId"]
    return inst, sg


def _resource(resource_id, rtype=ResourceType.EC2_INSTANCE):
    return Resource(id=resource_id, name="t", resource_type=rtype, region="us-east-1", state=ResourceState.RUNNING)


def test_instance_quarantine_snapshots_and_isolates_but_keeps_running(aws):
    inst, original_sg = _launch_instance(aws)
    executor = QuarantineExecutor("us-east-1", ec2_client=aws)

    state = executor.quarantine(_resource(inst), "quar-test")

    assert state["snapshot_ids"], "a backup snapshot must exist"
    snaps = aws.describe_snapshots(OwnerIds=["self"])["Snapshots"]
    assert {s["SnapshotId"] for s in snaps} >= set(state["snapshot_ids"])

    desc = aws.describe_instances(InstanceIds=[inst])["Reservations"][0]["Instances"][0]
    assert desc["State"]["Name"] == "running", "a stopped server cannot show who is knocking"
    assert [g["GroupId"] for g in desc["SecurityGroups"]] == [state["quarantine_sg_id"]]
    assert state["previous"]["security_group_ids"] == [original_sg]

    qsg = aws.describe_security_groups(GroupIds=[state["quarantine_sg_id"]])["SecurityGroups"][0]
    assert qsg["GroupName"] == QUARANTINE_SG_NAME
    assert qsg["IpPermissions"] == [] and qsg["IpPermissionsEgress"] == []


def test_instance_rollback_restores_groups_and_starts(aws):
    inst, original_sg = _launch_instance(aws)
    executor = QuarantineExecutor("us-east-1", ec2_client=aws)
    state = executor.quarantine(_resource(inst), "quar-test")

    executor.stop(inst)
    executor.rollback(inst, state)

    desc = aws.describe_instances(InstanceIds=[inst])["Reservations"][0]["Instances"][0]
    assert [g["GroupId"] for g in desc["SecurityGroups"]] == [original_sg]
    assert desc["State"]["Name"] in ("pending", "running")
    # Backups are never removed by a rollback
    assert aws.describe_snapshots(OwnerIds=["self"])["Snapshots"]


def test_quarantine_reuses_one_deny_all_group(aws):
    first, _ = _launch_instance(aws)
    second, _ = _launch_instance(aws)
    executor = QuarantineExecutor("us-east-1", ec2_client=aws)

    s1 = executor.quarantine(_resource(first), "quar-1")
    s2 = executor.quarantine(_resource(second), "quar-2")

    assert s1["quarantine_sg_id"] == s2["quarantine_sg_id"]


def test_failed_isolation_leaves_the_old_security_groups(aws, monkeypatch):
    inst, original_sg = _launch_instance(aws)
    executor = QuarantineExecutor("us-east-1", ec2_client=aws)

    def boom(**kwargs):
        raise RuntimeError("change denied")

    monkeypatch.setattr(executor.ec2, "modify_instance_attribute", boom)

    with pytest.raises(QuarantineError):
        executor.quarantine(_resource(inst), "quar-test")

    desc = aws.describe_instances(InstanceIds=[inst])["Reservations"][0]["Instances"][0]
    assert [g["GroupId"] for g in desc["SecurityGroups"]] == [original_sg]
    assert desc["State"]["Name"] == "running"


def test_volume_quarantine_only_snapshots_and_keeps_volume(aws):
    vol = aws.create_volume(AvailabilityZone="us-east-1a", Size=1)["VolumeId"]
    executor = QuarantineExecutor("us-east-1", ec2_client=aws)

    state = executor.quarantine(_resource(vol, ResourceType.EBS_VOLUME), "quar-test")

    assert len(state["snapshot_ids"]) == 1
    assert aws.describe_volumes(VolumeIds=[vol])["Volumes"][0]["VolumeId"] == vol


def test_unsupported_resource_type_is_refused(aws):
    executor = QuarantineExecutor("us-east-1", ec2_client=aws)
    with pytest.raises(QuarantineError):
        executor.quarantine(_resource("sg-123", ResourceType.SECURITY_GROUP), "quar-test")
