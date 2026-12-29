"""Shared rules for telling real AWS data apart from sample data."""

import os


class LiveDataError(Exception):
    """A real data source could not be read.

    In live mode this is raised instead of falling back to sample data, so fake resources
    can never be mistaken for real ones.
    """


def is_live_mode() -> bool:
    """True when the app is configured to read a real AWS account (APP_ENV=production)."""
    return os.getenv("APP_ENV", "development").lower() == "production"
