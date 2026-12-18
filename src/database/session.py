"""Database access: PostgreSQL in production, any async SQLAlchemy URL in general."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine

from src.config import get_settings
from src.core.exceptions import DatabaseError
from src.database.models import Base, FindingRecord, ScanRecord

FINDING_FIELDS = (
    "fingerprint",
    "rule_id",
    "severity",
    "title",
    "description",
    "suggestion",
    "resource_id",
    "resource_type",
    "resource_arn",
    "file_path",
    "line_number",
    "commit_hash",
    "confidence",
)

EXTRA_FIELDS = ("finding_id", "category", "account_id", "region", "impact", "evidence")


@asynccontextmanager
async def get_session() -> AsyncIterator[AsyncSession]:
    """Open a session and commit at the end. Tables are created when they are missing."""
    engine = create_async_engine(get_settings().postgres_url)
    try:
        async with engine.begin() as connection:
            await connection.run_sync(Base.metadata.create_all)
        async with AsyncSession(engine, expire_on_commit=False) as session, session.begin():
            yield session
    except (SQLAlchemyError, OSError) as e:
        # The driver message can contain the connection URL.
        raise DatabaseError(f"Database error: {type(e).__name__}. Is the database running?") from e
    finally:
        await engine.dispose()


async def init_db() -> None:
    """Create all tables."""
    async with get_session():
        pass


async def save_scan(results: dict[str, Any]) -> int:
    """Save a scan result. Returns the scan ID."""
    scan = ScanRecord(
        scan_type=results["scan_type"],
        target=results["target"],
        status=results["status"],
        started_at=datetime.fromisoformat(results["started_at"]),
        completed_at=(
            datetime.fromisoformat(results["completed_at"]) if results.get("completed_at") else None
        ),
        severity_counts=results["severity_counts"],
        errors=results["errors"],
        details=results["metadata"],
        findings=[
            FindingRecord(
                **{k: f.get(k) for k in FINDING_FIELDS},
                # These have no column of their own: there are no migrations.
                details={**(f.get("metadata") or {}), **{k: f.get(k) for k in EXTRA_FIELDS}},
            )
            for f in results["findings"]
        ],
    )
    async with get_session() as session:
        session.add(scan)
        await session.flush()
        return scan.id


async def list_scans(limit: int = 20) -> list[ScanRecord]:
    """The newest scans, without their findings."""
    async with get_session() as session:
        query = select(ScanRecord).order_by(ScanRecord.id.desc()).limit(limit)
        return list((await session.scalars(query)).all())
