"""Tests that live mode never shows sample data, never crashes on a normal AWS state,
and never calls a resource safe to delete without proof that it is unused.

AWS is faked: EC2 with moto, CloudTrail with a small stub (moto has no event history).
"""

from datetime import datetime, timedelta, timezone

import boto3
import pytest
from botocore.exceptions import NoCredentialsError
from fastapi.testclient import TestClient
from moto import mock_aws

import api.main as api_main
from engine.collectors import aws_collector as aws_mod
from engine.collectors import cloudtrail_collector as ct_mod
from engine.collectors.aws_collector import AWSCollector
from engine.collectors.cloudtrail_collector import CloudTrailCollector
from engine.collectors.github_collector import GitHubCollector
from engine.collectors.terraform_collector import TerraformCollector
from engine.linker import Linker
from engine.live_mode import LiveDataError
from engine.models import OwnerSource, ResourceState, RiskLevel
from engine.owner_resolver import OwnerResolver
from engine.readiness_checker import ReadinessChecker
from engine.risk_engine import RiskEngine

REGION = "us-east-1"
SEED_INSTANCE = "i-0a1b2c3d4e5f67890"


class FakeCloudTrail:
    """Returns prepared events per resource, or raises if told to."""

    def __init__(self, events=None, error=None):
        self.events = events or {}
        self.error = error

    def lookup_events(self, LookupAttributes=None, MaxResults=50):
        if self.error:
            raise self.error
        if LookupAttributes:
            return {"Events": self.events.get(LookupAttributes[0]["AttributeValue"], [])}
        return {"Events": [e for group in self.events.values() for e in group]}


def _event(name, days_ago, user="ankit"):
    return {
        "EventId": f"{name}-{days_ago}",
        "EventName": name,
        "EventTime": datetime.now(timezone.utc) - timedelta(days=days_ago),
        "Username": user,
    }


def _broken_boto3():
    class Broken:
        def __getattr__(self, _name):
            def fail(*args, **kwargs):
                raise NoCredentialsError()
            return fail

    return type("FakeBoto3", (), {"client": staticmethod(lambda *a, **k: Broken())})


@pytest.fixture
def aws(monkeypatch):
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    with mock_aws():
        yield boto3.client("ec2", region_name=REGION)


@pytest.fixture
def cloudtrail(monkeypatch):
    fake = FakeCloudTrail()
    monkeypatch.setattr(ct_mod, "boto3", type("B", (), {"client": staticmethod(lambda *a, **k: fake)}))
    return fake


def _live_linker(terraform=None):
    return Linker(
        aws_collector=AWSCollector(REGION, use_seed=False),
        cloudtrail_collector=CloudTrailCollector(REGION, use_seed=False),
        terraform_collector=terraform or TerraformCollector(use_seed=False),
        github_collector=GitHubCollector(use_seed=False),
    )


def _volume(ec2):
    return ec2.create_volume(AvailabilityZone=f"{REGION}a", Size=1)["VolumeId"]


def _verdict(linker, resource_id):
    return RiskEngine().evaluate_risk(linker.get_linked_resource_by_id(resource_id))


# ── 1. Sample data is never shown as live ────────────────────────────────────

@pytest.mark.parametrize("method", ["collect_ec2_instances", "collect_ebs_volumes", "collect_security_groups"])
def test_live_aws_failure_raises_instead_of_returning_sample_data(monkeypatch, method):
    monkeypatch.setattr(aws_mod, "boto3", _broken_boto3())
    with pytest.raises(LiveDataError):
        getattr(AWSCollector(REGION, use_seed=False), method)()


def test_live_cloudtrail_failure_raises_instead_of_returning_sample_events(cloudtrail):
    cloudtrail.error = NoCredentialsError()
    collector = CloudTrailCollector(REGION, use_seed=False)
    with pytest.raises(LiveDataError):
        collector.collect_all_events()
    with pytest.raises(LiveDataError):
        collector.get_events_for_resource(SEED_INSTANCE)


def test_live_terraform_and_github_do_not_use_sample_files(tmp_path):
    terraform = TerraformCollector(use_seed=False)
    terraform.live_state_path = tmp_path / "missing.tfstate"
    assert terraform.get_all_managed_resources() == {}
    assert GitHubCollector(use_seed=False).get_all_prs() == []


def test_live_readiness_does_not_tick_sources_that_are_not_connected(aws, cloudtrail, tmp_path):
    terraform = TerraformCollector(use_seed=False)
    terraform.live_state_path = tmp_path / "missing.tfstate"
    signals = ReadinessChecker(
        aws_collector=AWSCollector(REGION, use_seed=False),
        cloudtrail_collector=CloudTrailCollector(REGION, use_seed=False),
        terraform_collector=terraform,
        github_collector=GitHubCollector(use_seed=False),
    ).check_readiness().signals_available
    assert signals["AWS Inventory API"] is True
    assert signals["Terraform State"] is False
    assert signals["GitHub Repository & PRs"] is False


def test_cloudtrail_outage_is_reported_and_does_not_hide_the_inventory(aws, cloudtrail):
    vol = _volume(aws)
    cloudtrail.error = NoCredentialsError()
    linked = _live_linker().get_linked_resource_by_id(vol)
    assert linked.events == []
    assert any("could not be read" in c for c in linked.clues_missing)


def test_live_api_lists_real_resources_only(aws, cloudtrail, monkeypatch):
    vol = _volume(aws)
    monkeypatch.setattr(api_main, "linker", _live_linker())
    client = TestClient(api_main.app)
    ids = {r["id"] for r in client.get("/resources").json()}
    assert vol in ids
    assert SEED_INSTANCE not in ids
    assert client.get(f"/resources/{vol}").status_code == 200
    assert client.get(f"/resources/{SEED_INSTANCE}").status_code == 404


def test_live_api_returns_503_when_aws_cannot_be_read(monkeypatch):
    monkeypatch.setattr(aws_mod, "boto3", _broken_boto3())
    monkeypatch.setattr(api_main, "linker", _live_linker())
    client = TestClient(api_main.app)
    for path in ("/resources", f"/resources/{SEED_INSTANCE}", f"/resources/{SEED_INSTANCE}/verdict"):
        res = client.get(path)
        assert res.status_code == 503
        assert "AWS" in res.json()["detail"]


def test_live_owner_is_never_the_sample_company(aws, cloudtrail, monkeypatch):
    monkeypatch.delenv("ACCOUNT_OWNER", raising=False)
    vol = _volume(aws)
    cloudtrail.events = {vol: [_event("CreateVolume", 1, user="ankit")]}
    linked = _live_linker().get_linked_resource_by_id(vol)

    owner = OwnerResolver(use_seed=False).resolve_owner(linked)
    assert owner.source == OwnerSource.REVIEW_QUEUE
    assert "company.com" not in owner.name
    assert "ankit" in owner.explanation

    monkeypatch.setenv("ACCOUNT_OWNER", "cloud-team@example.org")
    owner = OwnerResolver(use_seed=False).resolve_owner(linked)
    assert owner.source == OwnerSource.ACCOUNT_OWNER
    assert owner.name == "cloud-team@example.org"


# ── 2. No "low risk" without proof that the resource is unused ───────────────

def test_new_unattached_volume_is_not_low_risk(aws, cloudtrail):
    vol = _volume(aws)
    cloudtrail.events = {vol: [_event("CreateVolume", 0)]}
    verdict = _verdict(_live_linker(), vol)
    assert verdict.risk_level == RiskLevel.BLOCKED
    assert verdict.verdict_blocked is True
    assert any("Unattached for only 0 days" in m for m in verdict.missing_evidence)


@pytest.mark.parametrize("events, expected", [
    ([("CreateVolume", 40)], RiskLevel.LOW_RISK),                                             # never attached
    ([("DetachVolume", 45), ("AttachVolume", 80)], RiskLevel.LOW_RISK),                       # detached long ago
    ([("DetachVolume", 3), ("AttachVolume", 80), ("CreateVolume", 85)], RiskLevel.BLOCKED),   # detached recently
    ([("AttachVolume", 60), ("CreateVolume", 85)], RiskLevel.BLOCKED),                        # detach time unknown
    ([("ModifyVolume", 50)], RiskLevel.BLOCKED),                                              # no history at all
])
def test_unattached_time_comes_from_cloudtrail(aws, cloudtrail, events, expected):
    vol = _volume(aws)
    cloudtrail.events = {vol: [_event(name, days) for name, days in events]}
    assert _verdict(_live_linker(), vol).risk_level == expected


def test_missing_terraform_state_is_not_evidence_for_deletion(aws, cloudtrail, tmp_path):
    vol = _volume(aws)
    cloudtrail.events = {vol: [_event("CreateVolume", 40)]}
    terraform = TerraformCollector(use_seed=False)
    terraform.live_state_path = tmp_path / "missing.tfstate"
    verdict = _verdict(_live_linker(terraform), vol)
    assert not any("Terraform" in e for e in verdict.evidence_for)
    assert any("Terraform" in m for m in verdict.missing_evidence)


def test_security_group_with_no_usage_proof_is_blocked_not_guessed(aws, cloudtrail):
    vpc = aws.describe_vpcs()["Vpcs"][0]["VpcId"]
    sg = aws.create_security_group(GroupName="g", Description="g", VpcId=vpc)["GroupId"]
    cloudtrail.events = {sg: [_event("CreateSecurityGroup", 10)]}
    assert _verdict(_live_linker(), sg).risk_level == RiskLevel.BLOCKED


def test_unproven_volume_cannot_be_quarantined(aws, cloudtrail, monkeypatch):
    vol = _volume(aws)
    cloudtrail.events = {vol: [_event("CreateVolume", 0)]}
    monkeypatch.setattr(api_main, "linker", _live_linker())
    res = TestClient(api_main.app).post(
        f"/resources/{vol}/quarantine",
        json={"approved_by": "qa@example.org", "acknowledge_high_risk": True},
    )
    assert res.status_code == 409


# ── 3. Every EC2 state can be read ───────────────────────────────────────────

@pytest.mark.parametrize("aws_state, expected", [
    ("pending", ResourceState.PENDING),
    ("running", ResourceState.RUNNING),
    ("shutting-down", ResourceState.SHUTTING_DOWN),
    ("terminated", ResourceState.TERMINATED),
    ("stopping", ResourceState.STOPPING),
    ("stopped", ResourceState.STOPPED),
    ("something-new", ResourceState.UNKNOWN),
])
def test_all_instance_states_are_readable(monkeypatch, aws_state, expected):
    class Client:
        def describe_instances(self):
            return {"Reservations": [{"Instances": [{"InstanceId": "i-1", "State": {"Name": aws_state}}]}]}

        def get_metric_data(self, **kwargs):
            return {"MetricDataResults": [{"Values": []}]}

    monkeypatch.setattr(aws_mod, "boto3", type("B", (), {"client": staticmethod(lambda *a, **k: Client())}))
    assert AWSCollector(REGION, use_seed=False).collect_ec2_instances()[0].state == expected
