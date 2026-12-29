"""Tests for telling apart resources made by a person, a pipeline or an AI agent."""

import json
from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient

from api.main import app
from db.database import load_seed_data
from engine.linker import LinkedResource, Linker
from engine.models import ConfidenceLevel, Event, EventSource, OriginKind, Resource, ResourceType
from engine.origin_detector import detect_origin
from mcp_tools.tools import get_resource_origin, get_resource_owner

ROLE_ARN = "arn:aws:sts::123456789012:assumed-role/runner/{}"
MCP_AGENT = "Boto3/1.40 md/awslabs#mcp#aws-api-mcp-server#1.3.0 md/via/AWS-API-MCP MCPClient/some-client#2.1 cfg/ro#0"


def _origin(record=None, in_terraform=False, events=None):
    """Detect the origin for one creation event shaped like CloudTrail's lookup_events answer."""
    if events is None:
        events = [Event(
            id="e1", resource_id="i-1", timestamp=datetime.now(timezone.utc), event_type="RunInstances",
            actor="ankit", source=EventSource.CLOUDTRAIL, description="d",
            metadata={"CloudTrailEvent": json.dumps(record)},
        )]
    resource = Resource(id="i-1", resource_type=ResourceType.EC2_INSTANCE)
    return detect_origin(LinkedResource(resource=resource, events=events, in_terraform=in_terraform))


@pytest.mark.parametrize("record, kind, confidence, name, run_id", [
    # The team's own tag
    ({"userIdentity": {"arn": ROLE_ARN.format("s"), "sessionContext": {"sourceIdentity": "agent=release-bot,run=4812"}}},
     OriginKind.AI_AGENT, ConfidenceLevel.HIGH, "release-bot", "4812"),
    ({"userIdentity": {"arn": ROLE_ARN.format("agent=release-bot,run=7")}},
     OriginKind.AI_AGENT, ConfidenceLevel.MEDIUM, "release-bot", "7"),
    ({"userIdentity": {"arn": ROLE_ARN.format("agent=release-bot")}},
     OriginKind.AI_AGENT, ConfidenceLevel.MEDIUM, "release-bot", None),
    # AWS MCP servers
    ({"userIdentity": {"invokedBy": "aws-mcp.amazonaws.com"}, "userAgent": "aws-mcp.amazonaws.com"},
     OriginKind.AI_AGENT, ConfidenceLevel.HIGH, None, None),
    ({"userIdentity": {}, "userAgent": MCP_AGENT}, OriginKind.AI_AGENT, ConfidenceLevel.MEDIUM, "some-client", None),
    ({"userIdentity": {}, "userAgent": "Boto3/1.34 awslabs/mcp/eks-mcp-server/0.1.2"},
     OriginKind.AI_AGENT, ConfidenceLevel.MEDIUM, None, None),
    # Pipelines and services
    ({"userIdentity": {"invokedBy": "cloudformation.amazonaws.com"}},
     OriginKind.PIPELINE, ConfidenceLevel.HIGH, "CloudFormation", None),
    ({"userAgent": "APN/1.0 HashiCorp/1.0 Terraform/1.9.0 aws-sdk-go-v2/1.30"},
     OriginKind.PIPELINE, ConfidenceLevel.MEDIUM, "Terraform", None),
    ({"userIdentity": {"invokedBy": "autoscaling.amazonaws.com"}},
     OriginKind.AWS_SERVICE, ConfidenceLevel.HIGH, "autoscaling.amazonaws.com", None),
    # A person in the console
    ({"userAgent": "Mozilla/5.0", "sessionCredentialFromConsole": "true"},
     OriginKind.PERSON, ConfidenceLevel.HIGH, "ankit", None),
])
def test_marks_are_recognised(record, kind, confidence, name, run_id):
    origin = _origin(record)
    assert (origin.kind, origin.confidence, origin.name, origin.run_id) == (kind, confidence, name, run_id)
    assert origin.evidence, "every answer must show its evidence"


@pytest.mark.parametrize("record", [
    {"userIdentity": {"type": "IAMUser", "userName": "ankit"}, "userAgent": "aws-cli/2.17 md/awscrt#0.20"},
    {"userIdentity": {"arn": ROLE_ARN.format("my-agent-session")}, "userAgent": "Boto3/1.34"},
    {"userIdentity": {"sessionContext": {"sourceIdentity": "ankit"}}},
    {},
])
def test_unmarked_call_is_unknown_and_never_called_a_person(record):
    origin = _origin(record)
    assert origin.kind == OriginKind.UNKNOWN
    assert "ankit" in origin.explanation
    assert origin.evidence == []


def test_broken_audit_record_is_unknown_not_a_crash():
    event = Event(id="e", resource_id="i-1", timestamp=datetime.now(timezone.utc), event_type="RunInstances",
                  actor="ankit", source=EventSource.CLOUDTRAIL, description="d", metadata={"CloudTrailEvent": "{oops"})
    assert _origin(events=[event]).kind == OriginKind.UNKNOWN


def test_no_creation_event():
    assert _origin(events=[]).kind == OriginKind.UNKNOWN
    from_terraform = _origin(events=[], in_terraform=True)
    assert (from_terraform.kind, from_terraform.confidence) == (OriginKind.PIPELINE, ConfidenceLevel.MEDIUM)


def test_sample_data_shows_every_main_kind():
    kinds = {rid: detect_origin(lr).kind for rid, lr in Linker().link_all().items()}
    assert kinds["i-0d4e5f6a7b8c9d0e1"] == OriginKind.AI_AGENT
    assert kinds["i-0a1b2c3d4e5f67890"] == OriginKind.PIPELINE
    assert kinds["i-0c3d4e5f6a7b8c9d0"] == OriginKind.PERSON
    assert kinds["vol-04d5e6f7a8b9c0d1e"] == OriginKind.UNKNOWN


def test_origin_is_available_in_the_api_and_the_agent_tools():
    res = TestClient(app).get("/resources/i-0d4e5f6a7b8c9d0e1/origin")
    assert res.status_code == 200
    assert (res.json()["kind"], res.json()["name"], res.json()["run_id"]) == ("ai_agent", "demo-coding-agent", "4812")
    assert get_resource_origin("i-0d4e5f6a7b8c9d0e1")["kind"] == OriginKind.AI_AGENT
    assert TestClient(app).get("/resources/i-nope/origin").status_code == 404


# ── Owner corrections count everywhere ───────────────────────────────────────

@pytest.fixture
def client():
    load_seed_data(force_reload=True)
    yield TestClient(app)
    load_seed_data(force_reload=True)


@pytest.mark.parametrize("payload, expected", [
    ({"confirmed": True, "corrected_owner": "Data Team"}, "Data Team"),
    ({"confirmed": False, "corrected_owner": "Data Team"}, "Data Team"),
    ({"confirmed": True}, "bob@company.com"),
])
def test_owner_feedback_is_used_by_the_api_and_the_agent_tools(client, payload, expected):
    vol = "vol-04d5e6f7a8b9c0d1e"
    assert client.post(f"/resources/{vol}/owner/confirm", json=payload).status_code == 200
    for owner in (client.get(f"/resources/{vol}/owner").json(), get_resource_owner(vol)):
        assert owner["name"] == expected
        assert owner["confidence"] == "HIGH"
        assert owner["source"] == "human_confirmed"


def test_rejecting_an_owner_without_naming_another_does_not_confirm_it(client):
    vol = "vol-04d5e6f7a8b9c0d1e"
    client.post(f"/resources/{vol}/owner/confirm", json={"confirmed": False})
    assert client.get(f"/resources/{vol}/owner").json()["source"] == "creator"
