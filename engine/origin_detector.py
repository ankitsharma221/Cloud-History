"""Works out what kind of actor created a resource: a person, a pipeline or an AI agent.

Every answer comes from a mark in the audit record. A call with no mark is reported as UNKNOWN,
because an AI agent using ordinary credentials looks exactly like a person.

Confidence: HIGH when AWS itself recorded the mark, MEDIUM when the calling tool reported it
about itself (a tool can leave its mark out or change it).
"""

import json
import re
from typing import Any, Dict, List, Optional, Tuple

from engine.linker import LinkedResource
from engine.models import ConfidenceLevel, Event, Origin, OriginKind

CREATION_EVENTS = {"CREATED", "RUNINSTANCES", "CREATEVOLUME", "CREATESECURITYGROUP"}

# The managed AWS MCP Server, through which AI agents call AWS. CloudTrail records it as the caller.
AWS_MCP_SERVICE = "aws-mcp.amazonaws.com"
CLOUDFORMATION_SERVICE = "cloudformation.amazonaws.com"

# Marks that AWS's open-source MCP servers add to the user agent (current and older format),
# e.g. "md/awslabs#mcp#aws-api-mcp-server#1.3.0 ... MCPClient/some-client#2.1"
MCP_SERVER_MARK = re.compile(r"md/awslabs#mcp#([\w.-]+)|awslabs/mcp/([\w.-]+)")
MCP_CLIENT_MARK = re.compile(r"MCPClient/([^\s#\]]+)")
TERRAFORM_MARK = re.compile(r"\bTerraform/", re.IGNORECASE)

# The tag a team sets on its own agents, as the STS source identity or role session name:
#   agent=<name>,run=<run id>
AGENT_TAG = re.compile(r"^agent=([\w+.@-]+)(?:,run=([\w+.@-]+))?")


def _audit_record(event: Event) -> Dict[str, Any]:
    """The full CloudTrail record if we have it, otherwise the event's own metadata."""
    raw = event.metadata.get("CloudTrailEvent")
    if raw:
        try:
            return json.loads(raw)
        except (TypeError, ValueError):
            pass
    return event.metadata


def _parse_agent_tag(value: Optional[str]) -> Optional[Tuple[str, Optional[str]]]:
    match = AGENT_TAG.match(value or "")
    return (match.group(1), match.group(2)) if match else None


def find_creation_event(events: List[Event]) -> Optional[Event]:
    created = [e for e in events if e.event_type.upper() in CREATION_EVENTS]
    return min(created, key=lambda e: e.timestamp) if created else None


def detect_origin(linked: LinkedResource) -> Origin:
    """Say who or what created a resource, with the evidence behind the answer."""
    resource_id = linked.resource.id
    event = find_creation_event(linked.events)
    if event is None:
        if linked.in_terraform:
            return Origin(
                resource_id=resource_id,
                kind=OriginKind.PIPELINE,
                name="Terraform",
                confidence=ConfidenceLevel.MEDIUM,
                explanation="No creation event was found, but the resource is managed in Terraform.",
                evidence=["Listed in the Terraform state"],
            )
        return Origin(
            resource_id=resource_id,
            kind=OriginKind.UNKNOWN,
            confidence=ConfidenceLevel.UNKNOWN,
            explanation="No creation event was found. CloudTrail event history only goes back 90 days.",
        )

    record = _audit_record(event)
    identity = record.get("userIdentity") or {}
    session = identity.get("sessionContext") or {}
    arn = identity.get("arn") or ""
    user_agent = record.get("userAgent") or ""
    invoked_by = identity.get("invokedBy") or ""
    access_used = arn or identity.get("userName") or event.actor

    def origin(kind: OriginKind, confidence: ConfidenceLevel, explanation: str, evidence: List[str],
               name: Optional[str] = None, run_id: Optional[str] = None) -> Origin:
        return Origin(
            resource_id=resource_id, kind=kind, name=name, run_id=run_id, access_used=access_used,
            confidence=confidence, explanation=explanation, evidence=evidence,
        )

    # 1. The team's own agent tag. Source identity cannot be changed during a session, so it is the
    #    strongest mark. A session name is chosen by whoever opens the session, so it is weaker.
    source_identity = session.get("sourceIdentity") or identity.get("sourceIdentity")
    tag = _parse_agent_tag(source_identity)
    if tag:
        return origin(
            OriginKind.AI_AGENT, ConfidenceLevel.HIGH, "Created by an AI agent that your team tagged.",
            [f"Source identity: {source_identity}"], name=tag[0], run_id=tag[1],
        )
    session_name = arn.rsplit("/", 1)[-1] if ":assumed-role/" in arn else None
    tag = _parse_agent_tag(session_name)
    if tag:
        return origin(
            OriginKind.AI_AGENT, ConfidenceLevel.MEDIUM, "Created by an AI agent named in the role session.",
            [f"Role session name: {session_name}"], name=tag[0], run_id=tag[1],
        )

    # 2. Calls that came through an AWS MCP server.
    client = MCP_CLIENT_MARK.search(user_agent)
    if AWS_MCP_SERVICE in (invoked_by, user_agent, record.get("sourceIPAddress")):
        return origin(
            OriginKind.AI_AGENT, ConfidenceLevel.HIGH, "Created by an AI agent through the AWS MCP Server.",
            [f"CloudTrail recorded the call as made by {AWS_MCP_SERVICE}"],
            name=client.group(1) if client else None,
        )
    server = MCP_SERVER_MARK.search(user_agent)
    if server:
        server_name = server.group(1) or server.group(2)
        return origin(
            OriginKind.AI_AGENT, ConfidenceLevel.MEDIUM, f"Created by an AI agent through {server_name}.",
            [f"User agent carries the mark of {server_name}"],
            name=client.group(1) if client else None,
        )

    # 3. Infrastructure pipelines.
    if invoked_by == CLOUDFORMATION_SERVICE:
        return origin(
            OriginKind.PIPELINE, ConfidenceLevel.HIGH, "Created by a CloudFormation stack.",
            [f"CloudTrail recorded the call as made by {CLOUDFORMATION_SERVICE}"], name="CloudFormation",
        )
    if TERRAFORM_MARK.search(user_agent):
        return origin(
            OriginKind.PIPELINE, ConfidenceLevel.MEDIUM, "Created by Terraform.",
            ["User agent reports Terraform"], name="Terraform",
        )

    # 4. Other AWS services acting on their own, e.g. auto scaling.
    if invoked_by.endswith(".amazonaws.com") or identity.get("type") == "AWSService":
        service = invoked_by or "an AWS service"
        return origin(
            OriginKind.AWS_SERVICE, ConfidenceLevel.HIGH, f"Created by {service}.",
            [f"CloudTrail recorded the call as made by {service}"], name=invoked_by or None,
        )

    # 5. A person in the AWS web console.
    if str(record.get("sessionCredentialFromConsole", "")).lower() == "true":
        return origin(
            OriginKind.PERSON, ConfidenceLevel.HIGH, "Created by a person signed in to the AWS console.",
            ["CloudTrail recorded an AWS console session"], name=event.actor,
        )

    return origin(
        OriginKind.UNKNOWN, ConfidenceLevel.LOW,
        f"Created with the access of '{event.actor}'. Nothing in the record shows whether a person, "
        "a script or an AI agent made the call.",
        [],
    )
