"""Progress display for scans. Written to stderr so stdout stays machine-readable."""

from typing import Any, Optional

from rich.progress import (
    BarColumn,
    MofNCompleteColumn,
    Progress,
    SpinnerColumn,
    TaskID,
    TextColumn,
    TimeElapsedColumn,
)

from src.core.logger import console


class ScanProgress:
    """Small wrapper around a Rich progress bar with named tasks."""

    def __init__(self, enabled: bool = True):
        self._progress = Progress(
            SpinnerColumn(),
            TextColumn("[bold blue]{task.description}"),
            BarColumn(bar_width=40),
            MofNCompleteColumn(),
            TimeElapsedColumn(),
            console=console,
            transient=True,
            disable=not enabled,
        )
        self._tasks: dict[str, TaskID] = {}

    def __enter__(self) -> "ScanProgress":
        self._progress.start()
        return self

    def __exit__(self, *exc: Any) -> None:
        self._progress.stop()

    def add_task(self, name: str, total: Optional[int], description: Optional[str] = None) -> None:
        """Add a named task."""
        self._tasks[name] = self._progress.add_task(description or name, total=total)

    def update(self, name: str, advance: int = 1) -> None:
        """Advance a named task."""
        if name in self._tasks:
            self._progress.update(self._tasks[name], advance=advance)
