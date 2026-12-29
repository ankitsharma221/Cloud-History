"""Owners confirmed or corrected by a person. These always win over the resolved guess."""

from typing import Dict, Optional

from sqlalchemy import or_
from sqlalchemy.orm import Session

from db.models_db import DBOwner
from engine.models import ConfidenceLevel, Owner, OwnerSource


def _to_owner(row: DBOwner) -> Owner:
    corrected = bool(row.user_correction)
    name = row.user_correction or row.name
    return Owner(
        resource_id=row.resource_id,
        name=name,
        # The stored team and email describe the original guess, so they do not apply to a correction.
        team=None if corrected else row.team,
        email=(name if "@" in name else None) if corrected else row.email,
        confidence=ConfidenceLevel.HIGH,
        source=OwnerSource.HUMAN_CONFIRMED,
        explanation="Corrected by a person" if corrected else "Confirmed by a person",
    )


def confirmed_owners(db: Session) -> Dict[str, Owner]:
    """Every owner a person has confirmed or corrected, by resource ID."""
    rows = db.query(DBOwner).filter(or_(DBOwner.confirmed_by_user.is_(True), DBOwner.user_correction.isnot(None)))
    return {row.resource_id: _to_owner(row) for row in rows}


def confirmed_owner(db: Session, resource_id: str) -> Optional[Owner]:
    return confirmed_owners(db).get(resource_id)


def save_owner_feedback(db: Session, guess: Owner, confirmed: bool, correction: Optional[str] = None) -> None:
    """Store a person's answer about the suggested owner. The caller commits."""
    row = db.query(DBOwner).filter(DBOwner.resource_id == guess.resource_id).first()
    if not row:
        row = DBOwner(
            resource_id=guess.resource_id, name=guess.name, team=guess.team, email=guess.email,
            confidence=guess.confidence.value, source=guess.source.value, explanation=guess.explanation,
        )
        db.add(row)
    row.confirmed_by_user = confirmed
    if correction:
        row.user_correction = correction
