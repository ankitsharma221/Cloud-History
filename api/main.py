"""FastAPI Application exposing Cloud Resource Archaeologist REST endpoints."""

import json
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional
from fastapi import FastAPI, Depends, HTTPException, Query, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from api import sign_in
from api.sign_in import approver
from auth import accounts
from db.database import get_db, init_db, load_seed_data
from db.models_db import DBResource, DBEvent, DBKnockCheck, DBRiskVerdict, DBQuarantine, DBUser
from db.owner_records import confirmed_owner, save_owner_feedback
from engine.models import (
    Resource,
    Timeline,
    Origin,
    Owner,
    RiskLevel,
    RiskVerdict,
    ReadinessReport,
    KnockReport,
    KnockStatus,
    QuarantineRecord,
    QuarantineStatus,
    ResourceState,
    ResourceType,
)
from engine.knock_runner import check_live_server, check_sample_server
from engine.live_mode import LiveDataError, is_live_mode
from engine.quarantine_executor import RUNNING_STATES, QuarantineExecutor, QuarantineError
from engine.linker import Linker
from engine.timeline_builder import TimelineBuilder
from engine.origin_detector import detect_origin
from engine.owner_resolver import OwnerResolver
from engine.risk_engine import RiskEngine
from engine.readiness_checker import ReadinessChecker

# Initialize database schema on startup. Sample data is only for sandbox mode.
init_db()
if not is_live_mode():
    load_seed_data()

app = FastAPI(
    title="Cloud Resource Archaeologist API",
    description="Evidence-based cloud resource provenance, ownership resolution, risk evaluation, and reversible decommissioning.",
    version="1.0.0",
    dependencies=[Depends(sign_in.signed_in_user)],
)
app.include_router(sign_in.router)


@app.exception_handler(LiveDataError)
def live_data_unavailable(request: Request, exc: LiveDataError):
    """Report that AWS could not be read. Sample data is never returned in its place."""
    return JSONResponse(status_code=503, content={"detail": str(exc)})


# Instantiate core engines
linker = Linker()
timeline_builder = TimelineBuilder()
owner_resolver = OwnerResolver()
risk_engine = RiskEngine()
readiness_checker = ReadinessChecker()


class OwnerConfirmRequest(BaseModel):
    """Ground truth confirmation or correction input."""
    confirmed: bool = Field(..., description="True if suggested owner is correct")
    corrected_owner: Optional[str] = Field(None, description="Actual owner name/team if correction is needed")


class QuarantineRequest(BaseModel):
    """Request to initiate safe reversible decommissioning."""
    watch_period_days: int = Field(14, ge=1, le=90, description="Duration of observation window")
    acknowledge_high_risk: bool = Field(
        False,
        description="Must be true to quarantine a HIGH_RISK resource. Never allows a BLOCKED resource.",
    )


# Tags that mark a resource as protected. Quarantine is refused unless the tag is removed by a human.
PROTECTED_TAG = "archaeologist-protected"


def _is_live_mode() -> bool:
    """True when the engine reads a real AWS account (APP_ENV=production)."""
    return is_live_mode()


def check_quarantine_gate(
    resource_id: str, payload: "QuarantineRequest", db: Session
):
    """Enforce approval rules on the server. Raises HTTPException(4xx) if quarantine is not allowed.

    The verdict is recomputed here from live evidence. Nothing the caller sends can override it.
    Returns (linked_resource, verdict) so the caller does not need to scan AWS a second time.
    """
    linked = linker.get_linked_resource_by_id(resource_id)
    if not linked:
        raise HTTPException(status_code=404, detail=f"Resource '{resource_id}' not found")

    verdict = risk_engine.evaluate_risk(linked)

    if verdict.verdict_blocked or verdict.risk_level == RiskLevel.BLOCKED:
        raise HTTPException(
            status_code=409,
            detail=f"Quarantine refused: verdict is BLOCKED ({verdict.block_reason}).",
        )

    if verdict.risk_level == RiskLevel.HIGH_RISK and not payload.acknowledge_high_risk:
        raise HTTPException(
            status_code=409,
            detail=(
                "Quarantine refused: verdict is HIGH_RISK. Active dependencies or production use were found. "
                "Resend with acknowledge_high_risk=true only after the owner has signed off."
            ),
        )

    if PROTECTED_TAG in linked.resource.tags:
        raise HTTPException(
            status_code=409,
            detail=f"Quarantine refused: resource carries the '{PROTECTED_TAG}' tag.",
        )

    already_active = (
        db.query(DBQuarantine)
        .filter(DBQuarantine.resource_id == resource_id, DBQuarantine.status.in_(["watching", "quarantined"]))
        .first()
    )
    if already_active:
        raise HTTPException(
            status_code=409,
            detail=f"Quarantine refused: {resource_id} is already in quarantine ({already_active.id}).",
        )

    return linked, verdict


def _ensure_db_resource(linked, db: Session) -> DBResource:
    """Return the DB row for a resource, creating it from engine data if it is not stored yet.

    The database is seeded with sample data only, so resources discovered live may not have a row.
    """
    db_res = db.query(DBResource).filter(DBResource.id == linked.resource.id).first()
    if db_res:
        return db_res
    r = linked.resource
    db_res = DBResource(
        id=r.id,
        name=r.name,
        resource_type=r.resource_type.value,
        region=r.region,
        created_at=r.created_at,
        state=r.state.value,
        cost_per_month=r.cost_per_month,
    )
    db_res.tags = r.tags
    db_res.details = r.details
    db_res.attached_to = r.attached_to
    db_res.dependencies = r.dependencies
    db.add(db_res)
    db.flush()
    return db_res


class StopRequest(BaseModel):
    """Request to stop a server whose network was already cut."""
    acknowledge_knocks: bool = Field(
        False,
        description="Must be true to stop a server when the knocking check is not quiet.",
    )


class RollbackRequest(BaseModel):
    """Request to undo quarantine and restore resource."""
    reason: str = Field(..., description="Reason for rollback, e.g. dependency error or user report")


# ── Health & Readiness ─────────────────────────────────────────────────────────

@app.get("/health", tags=["System"])
def health_check():
    """Health status endpoint."""
    return {"status": "ok", "timestamp": datetime.now(timezone.utc).isoformat()}


@app.get("/readiness", response_model=ReadinessReport, tags=["Observability"])
def get_readiness_report():
    """Evaluate audit signal availability and readiness."""
    return readiness_checker.check_readiness()


# ── Resources & Inventory ──────────────────────────────────────────────────────

@app.get("/resources", response_model=List[Resource], tags=["Inventory"])
def list_resources(db: Session = Depends(get_db)):
    """List all tracked cloud resources: straight from AWS in live mode, sample data otherwise."""
    if not linker.aws.use_seed:
        return linker.aws.collect_all_resources()

    db_resources = db.query(DBResource).all()
    results: List[Resource] = []
    for r in db_resources:
        results.append(
            Resource(
                id=r.id,
                name=r.name,
                resource_type=r.resource_type,
                region=r.region,
                created_at=r.created_at,
                tags=r.tags,
                state=r.state,
                cost_per_month=r.cost_per_month,
                details=r.details,
                attached_to=r.attached_to,
                dependencies=r.dependencies
            )
        )
    return results


@app.get("/resources/{resource_id}", response_model=Resource, tags=["Inventory"])
def get_resource(resource_id: str, db: Session = Depends(get_db)):
    """Retrieve details for a single resource by ID."""
    if not linker.aws.use_seed:
        live = next((r for r in linker.aws.collect_all_resources() if r.id == resource_id), None)
        if not live:
            raise HTTPException(status_code=404, detail=f"Resource '{resource_id}' not found")
        return live

    r = db.query(DBResource).filter(DBResource.id == resource_id).first()
    if not r:
        raise HTTPException(status_code=404, detail=f"Resource '{resource_id}' not found")
    return Resource(
        id=r.id,
        name=r.name,
        resource_type=r.resource_type,
        region=r.region,
        created_at=r.created_at,
        tags=r.tags,
        state=r.state,
        cost_per_month=r.cost_per_month,
        details=r.details,
        attached_to=r.attached_to,
        dependencies=r.dependencies
    )


# ── Provenance & History ───────────────────────────────────────────────────────

@app.get("/resources/{resource_id}/provenance", response_model=Dict[str, Any], tags=["Provenance"])
def get_resource_provenance(resource_id: str):
    """Generate the full chronological provenance timeline and story summary."""
    linked = linker.get_linked_resource_by_id(resource_id)
    if not linked:
        raise HTTPException(status_code=404, detail=f"Resource '{resource_id}' not found")

    timeline = timeline_builder.build_timeline(linked)
    story = timeline_builder.format_story_summary(timeline)

    return {
        "timeline": timeline,
        "story": story,
        "clues_found": linked.clues_found,
        "clues_missing": linked.clues_missing,
        "evidence_coverage": f"{linked.evidence_coverage_ratio:.1%}",
        "in_terraform": linked.in_terraform,
        "codeowners": linked.codeowners
    }


@app.get("/resources/{resource_id}/origin", response_model=Origin, tags=["Provenance"])
def get_resource_origin(resource_id: str):
    """Say whether a person, a pipeline or an AI agent created the resource, with evidence."""
    linked = linker.get_linked_resource_by_id(resource_id)
    if not linked:
        raise HTTPException(status_code=404, detail=f"Resource '{resource_id}' not found")
    return detect_origin(linked)


# ── Ownership & Ground Truth ──────────────────────────────────────────────────

@app.get("/resources/{resource_id}/owner", response_model=Owner, tags=["Ownership"])
def get_resource_owner(resource_id: str, db: Session = Depends(get_db)):
    """Resolve resource owner using the 5-step fallback chain."""
    confirmed = confirmed_owner(db, resource_id)
    if confirmed:
        return confirmed

    linked = linker.get_linked_resource_by_id(resource_id)
    if not linked:
        raise HTTPException(status_code=404, detail=f"Resource '{resource_id}' not found")

    return owner_resolver.resolve_owner(linked)


@app.post("/resources/{resource_id}/owner/confirm", tags=["Ownership"])
def confirm_or_correct_owner(
    resource_id: str,
    payload: OwnerConfirmRequest,
    user: DBUser = Depends(approver),
    db: Session = Depends(get_db)
):
    """Confirm or correct the suggested owner, recording ground truth."""
    linked = linker.get_linked_resource_by_id(resource_id)
    if not linked:
        raise HTTPException(status_code=404, detail=f"Resource '{resource_id}' not found")

    owner_guess = owner_resolver.resolve_owner(linked)

    save_owner_feedback(db, owner_guess, payload.confirmed, payload.corrected_owner)
    accounts.record(
        db, user.email, "answered owner question",
        f"{resource_id}: {payload.corrected_owner or ('confirmed ' if payload.confirmed else 'rejected ') + owner_guess.name}",
    )
    db.commit()

    return {
        "status": "success",
        "resource_id": resource_id,
        "confirmed": payload.confirmed,
        "recorded_owner": payload.corrected_owner or owner_guess.name,
        "message": "Ground truth ownership feedback stored successfully."
    }


# ── Risk Assessment ───────────────────────────────────────────────────────────

@app.get("/resources/{resource_id}/verdict", response_model=RiskVerdict, tags=["Risk"])
def get_resource_verdict(resource_id: str, db: Session = Depends(get_db)):
    """Evaluate deletion risk verdict with evidence."""
    linked = linker.get_linked_resource_by_id(resource_id)
    if not linked:
        raise HTTPException(status_code=404, detail=f"Resource '{resource_id}' not found")

    verdict = risk_engine.evaluate_risk(linked)

    # Persist verdict record in database
    db_verdict = DBRiskVerdict(
        resource_id=resource_id,
        risk_level=verdict.risk_level.value,
        monthly_savings=verdict.monthly_savings,
        evidence_for_json=str(verdict.evidence_for),
        evidence_against_json=str(verdict.evidence_against),
        missing_evidence_json=str(verdict.missing_evidence),
        verdict_blocked=verdict.verdict_blocked,
        block_reason=verdict.block_reason,
        required_actions_json=str(verdict.required_actions)
    )
    db.add(db_verdict)
    db.commit()

    return verdict


# ── Reversible Decommissioning & Quarantine ──────────────────────────────────

@app.post("/resources/{resource_id}/quarantine", response_model=Dict[str, Any], tags=["Decommissioning"])
def start_quarantine(
    resource_id: str,
    payload: QuarantineRequest,
    user: DBUser = Depends(approver),
    db: Session = Depends(get_db)
):
    """Start reversible quarantine: create backup snapshot, isolate resource, and start watch period.

    A server keeps running, so the knocking check can show who still needs it. Stopping it is a
    separate step (see stop_quarantined_server).
    The server re-checks the risk verdict itself before doing anything (see check_quarantine_gate).
    In live mode (APP_ENV=production) the snapshot and isolation are real AWS actions.
    In any other mode it is a recorded simulation, and the response says so.
    """
    linked, verdict = check_quarantine_gate(resource_id, payload, db)
    db_res = _ensure_db_resource(linked, db)

    quarantine_id = f"quar-{uuid.uuid4().hex[:8]}"
    now = datetime.now(timezone.utc)
    watch_until = now + timedelta(days=payload.watch_period_days)

    live = _is_live_mode()
    is_server = linked.resource.resource_type == ResourceType.EC2_INSTANCE
    logs = [
        f"[{now.isoformat()}] Quarantine initiated by {user.email}",
        f"[{now.isoformat()}] Gate passed: verdict {verdict.risk_level.value}"
        + (" (high risk acknowledged by approver)" if verdict.risk_level == RiskLevel.HIGH_RISK else ""),
    ]
    prev_state: Dict[str, Any] = {"state": db_res.state, "tags": db_res.tags, "details": db_res.details}

    if live:
        executor = QuarantineExecutor(region_name=linked.resource.region)
        try:
            aws_state = executor.quarantine(linked.resource, quarantine_id)
        except QuarantineError as e:
            raise HTTPException(status_code=502, detail=str(e))
        prev_state["aws"] = aws_state
        snapshot_id = ",".join(aws_state["snapshot_ids"])
        logs.extend(f"[{now.isoformat()}] {a}" for a in aws_state["actions"])
        mode = "live"
    else:
        # Simulation only: nothing in AWS is touched and the snapshot id is not real.
        snapshot_id = f"simulated-{uuid.uuid4().hex[:8]}"
        logs.append(f"[{now.isoformat()}] SIMULATION: no AWS changes made (APP_ENV is not 'production')")
        mode = "simulation"

    logs.append(
        f"[{now.isoformat()}] Observation watch window active until {watch_until.isoformat()} "
        f"({payload.watch_period_days} days)"
    )

    quarantine_rec = DBQuarantine(
        id=quarantine_id,
        resource_id=resource_id,
        status="watching",
        initiated_at=now,
        approved_by=user.email,
        snapshot_id=snapshot_id,
        watch_period_days=payload.watch_period_days,
        watch_until=watch_until,
        problem_detected=False,
    )
    quarantine_rec.previous_state = prev_state
    quarantine_rec.logs = logs

    db_res.state = "quarantined"
    db.add(quarantine_rec)
    accounts.record(db, user.email, "started quarantine", f"{resource_id} ({mode}, {verdict.risk_level.value})")
    db.commit()

    return {
        "quarantine_id": quarantine_id,
        "resource_id": resource_id,
        "status": "watching",
        "mode": mode,
        "snapshot_id": snapshot_id,
        "watch_until": watch_until.isoformat(),
        "monthly_savings_pending": db_res.cost_per_month,
        "message": (
            f"Resource {resource_id} backed up in AWS and placed under observation. Fully reversible."
            + (" Its network is cut but it is still running and still billed until you stop it." if is_server else "")
            if live
            else f"SIMULATION: {resource_id} recorded as quarantined. No AWS changes were made."
        ),
    }


def _utc(value: datetime) -> datetime:
    """SQLite returns times without a time zone. They are always stored as UTC."""
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def _active_quarantine(resource_id: str, db: Session) -> DBQuarantine:
    latest = (
        db.query(DBQuarantine)
        .filter(DBQuarantine.resource_id == resource_id)
        .order_by(DBQuarantine.initiated_at.desc())
        .first()
    )
    if not latest or latest.status not in ("watching", "quarantined"):
        raise HTTPException(status_code=400, detail=f"No active quarantine found for {resource_id}")
    return latest


def _quarantined_running_server(resource_id: str, db: Session):
    """The DB rows of a quarantined server that this tool has not stopped yet."""
    db_res = db.query(DBResource).filter(DBResource.id == resource_id).first()
    if not db_res:
        raise HTTPException(status_code=404, detail=f"Resource '{resource_id}' not found")
    if db_res.resource_type != ResourceType.EC2_INSTANCE.value:
        raise HTTPException(status_code=400, detail="Only servers have a network to watch and can be stopped.")
    quarantine = _active_quarantine(resource_id, db)
    if quarantine.status == "quarantined":
        raise HTTPException(status_code=400, detail=f"{resource_id} is already stopped.")
    return db_res, quarantine


def _run_knock_check(db_res: DBResource, quarantine: DBQuarantine, db: Session) -> KnockReport:
    """Run the check, save the result as evidence and add it to the quarantine log."""
    previous = quarantine.previous_state
    if previous.get("aws"):
        try:
            report = check_live_server(db_res.id, previous["aws"], _utc(quarantine.watch_until), db_res.region)
        except QuarantineError as e:
            raise HTTPException(status_code=502, detail=str(e))
    else:
        report = check_sample_server(
            db_res.id, db_res.details.get("private_ip", ""), previous.get("state") in RUNNING_STATES,
            db_res.dependencies, timedelta(days=quarantine.watch_period_days),
        )

    db.add(DBKnockCheck(
        quarantine_id=quarantine.id, checked_at=report.checked_at, status=report.status.value,
        report_json=report.model_dump_json(),
    ))
    label = "SIMULATION, sample traffic: " if report.simulated else ""
    quarantine.logs = quarantine.logs + [
        f"[{report.checked_at.isoformat()}] Knocking check: {label}{report.status.value}. {report.explanation}"
    ]
    if report.status == KnockStatus.KNOCKS_FOUND:
        quarantine.problem_detected = True
        quarantine.problem_details = report.explanation
    db.commit()
    return report


@app.post("/resources/{resource_id}/knock-check", response_model=KnockReport, tags=["Decommissioning"])
def check_who_is_knocking(resource_id: str, db: Session = Depends(get_db)):
    """Show who still tries to use a server after its network was cut. Changes nothing in AWS."""
    db_res, quarantine = _quarantined_running_server(resource_id, db)
    return _run_knock_check(db_res, quarantine, db)


@app.post("/resources/{resource_id}/stop", response_model=Dict[str, Any], tags=["Decommissioning"])
def stop_quarantined_server(
    resource_id: str,
    payload: StopRequest,
    user: DBUser = Depends(approver),
    db: Session = Depends(get_db)
):
    """Stop a server whose network was cut. Runs a fresh knocking check first.

    Refused unless the check is quiet, or the approver accepts the result with acknowledge_knocks.
    """
    db_res, quarantine = _quarantined_running_server(resource_id, db)
    aws_state = quarantine.previous_state.get("aws")
    if quarantine.server_is_stopped:
        raise HTTPException(status_code=400, detail=f"{resource_id} is already stopped.")

    report = _run_knock_check(db_res, quarantine, db)
    if report.status != KnockStatus.QUIET and not payload.acknowledge_knocks:
        raise HTTPException(
            status_code=409,
            detail=f"Stop refused: {report.explanation} Resend with acknowledge_knocks=true to stop it anyway.",
        )

    now = datetime.now(timezone.utc)
    logs = quarantine.logs + [
        f"[{now.isoformat()}] Stop approved by {user.email}"
        + ("" if report.status == KnockStatus.QUIET else f" although the knocking check says '{report.status.value}'")
    ]
    if aws_state:
        try:
            actions = QuarantineExecutor(region_name=db_res.region).stop(resource_id)
        except QuarantineError as e:
            quarantine.logs = logs + [f"[{now.isoformat()}] STOP FAILED: {e}"]
            db.commit()
            raise HTTPException(status_code=502, detail=str(e))
    else:
        actions = ["SIMULATION: no AWS changes made"]
    quarantine.logs = logs + [f"[{now.isoformat()}] {a}" for a in actions]
    quarantine.status = "quarantined"
    accounts.record(db, user.email, "stopped server", f"{resource_id} (knocking check: {report.status.value})")
    db.commit()

    return {
        "status": "quarantined",
        "mode": "live" if aws_state else "simulation",
        "resource_id": resource_id,
        "knock_status": report.status.value,
        "actions_taken": actions,
        "message": f"{resource_id} is stopped. You can still roll it back." if aws_state
        else f"SIMULATION: {resource_id} recorded as stopped. No AWS changes were made.",
    }


@app.post("/resources/{resource_id}/rollback", response_model=Dict[str, Any], tags=["Decommissioning"])
def rollback_quarantine(
    resource_id: str,
    payload: RollbackRequest,
    user: DBUser = Depends(approver),
    db: Session = Depends(get_db)
):
    """Roll back quarantine immediately, restoring the resource to its previous operational state."""
    db_res = db.query(DBResource).filter(DBResource.id == resource_id).first()
    if not db_res:
        raise HTTPException(status_code=404, detail=f"Resource '{resource_id}' not found")

    active_quarantine = _active_quarantine(resource_id, db)
    now = datetime.now(timezone.utc)
    logs = active_quarantine.logs
    logs.append(f"[{now.isoformat()}] ROLLBACK TRIGGERED by {user.email}: {payload.reason}")

    # Restore previous operational state
    prev = active_quarantine.previous_state
    aws_state = prev.get("aws")
    actions_taken: List[str] = []
    if aws_state:
        try:
            actions_taken = QuarantineExecutor(region_name=db_res.region).rollback(resource_id, aws_state)
        except QuarantineError as e:
            logs.append(f"[{now.isoformat()}] ROLLBACK FAILED: {e}")
            active_quarantine.logs = logs
            db.commit()
            raise HTTPException(status_code=502, detail=str(e))
        logs.extend(f"[{now.isoformat()}] {a}" for a in actions_taken)
        mode = "live"
    else:
        actions_taken = ["SIMULATION: no AWS changes to undo"]
        logs.append(f"[{now.isoformat()}] {actions_taken[0]}")
        mode = "simulation"
    db_res.state = prev.get("state", "running")

    active_quarantine.status = "rolled_back"
    active_quarantine.problem_detected = True
    active_quarantine.problem_details = payload.reason
    active_quarantine.logs = logs
    accounts.record(db, user.email, "rolled back", f"{resource_id}: {payload.reason}")
    db.commit()

    return {
        "status": "rolled_back",
        "mode": mode,
        "resource_id": resource_id,
        "restored_state": db_res.state,
        "rollback_reason": payload.reason,
        "actions_taken": actions_taken,
        "message": f"Quarantine rolled back for {resource_id}.",
    }


@app.get("/resources/{resource_id}/audit", tags=["Decommissioning"])
def get_audit_trail(resource_id: str, db: Session = Depends(get_db)):
    """Retrieve full audit log history for a resource."""
    events = db.query(DBEvent).filter(DBEvent.resource_id == resource_id).order_by(DBEvent.timestamp.asc()).all()
    quarantines = db.query(DBQuarantine).filter(DBQuarantine.resource_id == resource_id).order_by(DBQuarantine.initiated_at.desc()).all()
    knock_checks: Dict[str, List[Any]] = {q.id: [] for q in quarantines}
    for check in (
        db.query(DBKnockCheck).filter(DBKnockCheck.quarantine_id.in_(knock_checks)).order_by(DBKnockCheck.id.desc())
    ):
        knock_checks[check.quarantine_id].append(json.loads(check.report_json))

    return {
        "resource_id": resource_id,
        "lifecycle_events": [
            {
                "id": e.id,
                "timestamp": e.timestamp.isoformat(),
                "event_type": e.event_type,
                "actor": e.actor,
                "source": e.source,
                "description": e.description
            }
            for e in events
        ],
        "quarantine_workflows": [
            {
                "id": q.id,
                "status": q.status,
                "initiated_at": q.initiated_at.isoformat(),
                "approved_by": q.approved_by,
                "snapshot_id": q.snapshot_id,
                "watch_until": q.watch_until.isoformat() if q.watch_until else None,
                "problem_detected": q.problem_detected,
                "problem_details": q.problem_details,
                "logs": q.logs,
                "knock_checks": knock_checks[q.id],
            }
            for q in quarantines
        ]
    }
