"""MCP Tools layer for exposing Cloud Resource Archaeologist engine to AI agents."""

import json
from typing import Any, Dict, List, Optional
from engine.linker import Linker
from engine.live_mode import LiveDataError, is_live_mode
from engine.timeline_builder import TimelineBuilder
from engine.origin_detector import detect_origin
from engine.owner_resolver import OwnerResolver
from engine.risk_engine import RiskEngine
from engine.readiness_checker import ReadinessChecker
from db.database import SessionLocal, init_db, load_seed_data
from db.models_db import DBResource, DBQuarantine
from db.owner_records import confirmed_owner

# Ensure DB is ready. Sample data is only for sandbox mode.
init_db()
if not is_live_mode():
    load_seed_data()

_linker = Linker()
_timeline_builder = TimelineBuilder()
_owner_resolver = OwnerResolver()
_risk_engine = RiskEngine()
_readiness_checker = ReadinessChecker()


def get_readiness_report() -> Dict[str, Any]:
    """Check availability of audit sources (CloudTrail, VPC Flow Logs, Terraform, GitHub) and overall readiness score."""
    report = _readiness_checker.check_readiness()
    return report.model_dump()


def list_cloud_resources() -> List[Dict[str, Any]]:
    """List all discovered cloud resources across EC2 instances, EBS volumes, and Security Groups."""
    if not _linker.aws.use_seed:
        return [
            {
                "id": r.id,
                "name": r.name,
                "type": r.resource_type.value,
                "region": r.region,
                "state": r.state.value,
                "cost_per_month": r.cost_per_month,
                "tags": r.tags,
                "details": r.details,
                "attached_to": r.attached_to,
                "dependencies": r.dependencies,
            }
            for r in _linker.aws.collect_all_resources()
        ]

    db = SessionLocal()
    try:
        resources = db.query(DBResource).all()
        return [
            {
                "id": r.id,
                "name": r.name,
                "type": r.resource_type,
                "region": r.region,
                "state": r.state,
                "cost_per_month": r.cost_per_month,
                "tags": r.tags,
                "details": r.details,
                "attached_to": r.attached_to,
                "dependencies": r.dependencies
            }
            for r in resources
        ]
    finally:
        db.close()


def get_resource_provenance(resource_id: str) -> Dict[str, Any]:
    """Retrieve full chronological provenance timeline and plain-English story for a cloud resource.

    Args:
        resource_id: AWS resource identifier (e.g. 'i-0a1b2c3d4e5f67890' or 'vol-04d5e6f7a8b9c0d1e')
    """
    linked = _linker.get_linked_resource_by_id(resource_id)
    if not linked:
        return {"error": f"Resource '{resource_id}' not found in inventory."}

    timeline = _timeline_builder.build_timeline(linked)
    story = _timeline_builder.format_story_summary(timeline)

    return {
        "resource_id": resource_id,
        "resource_name": linked.resource.name,
        "type": linked.resource.resource_type.value,
        "cost_per_month": linked.resource.cost_per_month,
        "evidence_coverage": f"{linked.evidence_coverage_ratio:.1%}",
        "clues_found": linked.clues_found,
        "clues_missing": linked.clues_missing,
        "in_terraform": linked.in_terraform,
        "codeowners": linked.codeowners,
        "story": story,
        "events": [e.model_dump() for e in timeline.events]
    }


def get_resource_origin(resource_id: str) -> Dict[str, Any]:
    """Say whether a person, a pipeline or an AI agent created a resource, with the evidence.

    "unknown" means the audit record holds no mark. Report it as unknown and do not guess.

    Args:
        resource_id: AWS resource identifier
    """
    linked = _linker.get_linked_resource_by_id(resource_id)
    if not linked:
        return {"error": f"Resource '{resource_id}' not found in inventory."}
    return detect_origin(linked).model_dump()


def get_resource_owner(resource_id: str) -> Dict[str, Any]:
    """Identify the current responsible team or owner using a 5-step fallback chain with confidence rating.

    Args:
        resource_id: AWS resource identifier
    """
    linked = _linker.get_linked_resource_by_id(resource_id)
    if not linked:
        return {"error": f"Resource '{resource_id}' not found in inventory."}

    db = SessionLocal()
    try:
        owner = confirmed_owner(db, resource_id) or _owner_resolver.resolve_owner(linked)
    finally:
        db.close()
    return owner.model_dump()


def get_deletion_risk_verdict(resource_id: str) -> Dict[str, Any]:
    """Assess whether a resource is safe to retire based on usage, dependencies, and IaC status.

    Args:
        resource_id: AWS resource identifier
    """
    linked = _linker.get_linked_resource_by_id(resource_id)
    if not linked:
        return {"error": f"Resource '{resource_id}' not found in inventory."}

    verdict = _risk_engine.evaluate_risk(linked)
    return verdict.model_dump()


# ── Actions for signed-in people ─────────────────────────────────────────────
# Used by the dashboard. They need a person's session token, so they must not be given to an AI agent.
# A refusal comes back as {"detail": "..."} rather than raising.

def _post_as(token: str, path: str, body: Dict[str, Any]) -> Dict[str, Any]:
    """Send a request to the API as the signed-in user. The API checks the session and the role."""
    from api.main import app
    from fastapi.testclient import TestClient

    return TestClient(app).post(path, json=body, headers={"Authorization": f"Bearer {token}"}).json()


def start_safe_quarantine(
    token: str, resource_id: str, watch_period_days: int = 14, acknowledge_high_risk: bool = False,
) -> Dict[str, Any]:
    """Back up a resource, cut its network and start the watch period. A server keeps running.

    BLOCKED resources are refused, and HIGH_RISK ones too unless acknowledge_high_risk is set.
    """
    return _post_as(token, f"/resources/{resource_id}/quarantine", {
        "watch_period_days": watch_period_days, "acknowledge_high_risk": acknowledge_high_risk,
    })


def stop_quarantined_server(token: str, resource_id: str, acknowledge_knocks: bool = False) -> Dict[str, Any]:
    """Stop a server whose network was already cut, after a fresh knocking check."""
    return _post_as(token, f"/resources/{resource_id}/stop", {"acknowledge_knocks": acknowledge_knocks})


def rollback_quarantine(token: str, resource_id: str, reason: str) -> Dict[str, Any]:
    """Undo a quarantine and restore the resource."""
    return _post_as(token, f"/resources/{resource_id}/rollback", {"reason": reason})


# ── Read-only tools for quarantined resources ────────────────────────────────

def _read(route, resource_id: str) -> Any:
    """Run a read-only API function in this process."""
    from fastapi import HTTPException

    db = SessionLocal()
    try:
        return route(resource_id, db)
    except HTTPException as e:
        return {"detail": e.detail}
    except LiveDataError as e:
        return {"detail": str(e)}
    finally:
        db.close()


def check_who_is_knocking(resource_id: str) -> Dict[str, Any]:
    """Show who still tries to use a quarantined server, from its network logs. Changes nothing in AWS.

    "unknown" and "watching" are not proof that the server is unused. Never report them as safe to stop.
    A refusal comes back as {"detail": "..."} rather than raising.

    Args:
        resource_id: AWS resource identifier of a server in quarantine
    """
    from api import main

    report = _read(main.check_who_is_knocking, resource_id)
    return report if isinstance(report, dict) else report.model_dump(mode="json")


def get_resource_audit_trail(resource_id: str) -> Dict[str, Any]:
    """Retrieve full audit trail of lifecycle events and quarantine actions for a resource.

    Args:
        resource_id: AWS resource identifier
    """
    from api import main

    return _read(main.get_audit_trail, resource_id)
