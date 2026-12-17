"""Builders and subprocess helpers shared by the test suite."""

from __future__ import annotations

import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sprayspot.models import SignInEvent

ROOT = Path(__file__).resolve().parents[1]
SAMPLES = ROOT / "samples"
BASE = datetime(2026, 6, 15, 12, 0, tzinfo=timezone.utc)


def event(
    offset_seconds: int,
    username: str,
    source_ip: str,
    *,
    success: bool = False,
    log_source: str = "entra",
    result: str | None = None,
) -> SignInEvent:
    if result is None:
        result = "0" if success else "50126"
    return SignInEvent(
        timestamp=BASE + timedelta(seconds=offset_seconds),
        username=username,
        source_ip=source_ip,
        success=success,
        log_source=log_source,
        result=result,
    )


def run_cli(*args: str, stdin: str | None = None) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["PYTHONPATH"] = str(ROOT / "src") + os.pathsep + env.get("PYTHONPATH", "")
    return subprocess.run(
        [sys.executable, "-m", "sprayspot", *args],
        cwd=ROOT,
        input=stdin,
        capture_output=True,
        text=True,
        check=False,
        env=env,
    )
