"""Normalized sign-in events and spray alerts."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime


@dataclass(frozen=True)
class SignInEvent:
    """One sign-in attempt from an Entra ID or Okta log."""

    timestamp: datetime
    username: str
    source_ip: str
    success: bool
    log_source: str
    result: str = ""


@dataclass(frozen=True)
class SuccessHit:
    """A successful sign-in that followed spray attempts against the same account."""

    username: str
    timestamp: datetime
    source_ip: str


@dataclass(frozen=True)
class SprayAlert:
    """A password-spray campaign from one source address."""

    severity: str
    source_ip: str
    window_start: datetime
    window_end: datetime
    distinct_accounts: int
    total_failures: int
    max_attempts_per_account: int
    avg_attempts_per_account: float
    accounts: tuple[str, ...]
    attempts_per_account: tuple[tuple[str, int], ...]
    post_spray_successes: tuple[SuccessHit, ...]


@dataclass(frozen=True)
class DetectionConfig:
    """Thresholds that separate spraying from single-account brute force."""

    window_minutes: int = 60
    min_accounts: int = 5
    max_attempts_per_account: int = 3


@dataclass
class DetectionResult:
    """Scan totals plus any spray alerts."""

    events_scanned: int
    failed_attempts: int
    successful_signins: int
    files_read: int
    config: DetectionConfig
    alerts: list[SprayAlert] = field(default_factory=list)
