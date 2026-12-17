"""Read Entra ID and Okta sign-in logs into normalized events.

Accepted shapes:

* Entra ID: a JSON array, newline-delimited JSON, a ``{"value": [...]}``
  export, or a CSV export.
* Okta System Log: a JSON array, newline-delimited JSON, or a CSV export.

``log_type`` is ``auto``, ``entra``, or ``okta``. Automatic detection uses
field names, so no filename convention is required.
"""

from __future__ import annotations

import csv
import io
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

from sprayspot.models import SignInEvent

LOG_TYPES = ("auto", "entra", "okta")

# Okta System Log events that represent a password or primary sign-in attempt.
# MFA challenges and account lifecycle events are not spray attempts.
_OKTA_AUTH_EVENTS = frozenset(
    {
        "user.session.start",
        "user.authentication.sso",
        "user.authentication.auth_via_ad_agent",
        "user.authentication.auth_via_radius",
        "user.authentication.auth_via_richclient",
    }
)

_SUCCESS_TEXT = frozenset(
    {
        "0",
        "success",
        "succeeded",
        "successful",
        "true",
        "allow",
        "allowed",
    }
)
_FAILURE_TEXT = frozenset(
    {
        "failure",
        "failed",
        "fail",
        "interrupted",
        "deny",
        "denied",
        "unsuccessful",
        "abandoned",
        "false",
    }
)

_ENTRA_TIME_KEYS = (
    "createdDateTime",
    "created_date_time",
    "TimeGenerated",
    "Date (UTC)",
    "date",
    "timestamp",
    "time",
)
_OKTA_TIME_KEYS = (
    "published",
    "timestamp",
    "time",
    "createdDateTime",
)
_ENTRA_USER_KEYS = (
    "userPrincipalName",
    "user_principal_name",
    "User principal name",
    "username",
    "user",
)
_OKTA_USER_KEYS = (
    "actor.alternateId",
    "alternateId",
    "actor.alternate_id",
    "username",
    "user",
)
_IP_KEYS = (
    "ipAddress",
    "IPAddress",
    "IP address",
    "ClientIP",
    "clientIP",
    "client.ipAddress",
    "ip",
)
_ENTRA_CODE_KEYS = (
    "status.errorCode",
    "errorCode",
    "ResultType",
    "resultType",
)
_TEXT_RESULT_KEYS = (
    "Status",
    "status",
    "result",
    "outcome.result",
    "outcome",
)

_TIMESTAMP = re.compile(
    r"^(?P<prefix>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})"
    r"(?:\.(?P<fraction>\d+))?"
    r"(?P<tz>Z|[+-]\d{2}:?\d{2})?$"
)


class ParseError(ValueError):
    """A log file could not be read or its format could not be determined."""


def load_events(path: Path, log_type: str = "auto") -> list[SignInEvent]:
    """Load sign-in events from a UTF-8 log file."""

    label = str(path)
    try:
        text = path.read_text(encoding="utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ParseError(f"{label}: not valid UTF-8") from exc
    except OSError as exc:
        raise ParseError(f"{label}: {exc.strerror}") from exc
    return parse_text(text, log_type, label=label)


def parse_text(text: str, log_type: str = "auto", label: str = "input") -> list[SignInEvent]:
    """Parse one log document from an in-memory string."""

    if log_type not in LOG_TYPES:
        raise ParseError(f"unsupported log type {log_type!r}")
    text = text.lstrip("\ufeff")
    if not text.strip():
        return []
    records, kind = _load_records(text, label)
    if not records:
        return []
    source = log_type if log_type != "auto" else _sniff(records, label)
    events = _convert(records, source, label)
    if not events:
        print(
            f"warning: {label}: no sign-in events recognized as {source}",
            file=sys.stderr,
        )
    return events


def _load_records(text: str, label: str) -> tuple[list[dict], str]:
    stripped = text.lstrip()
    if stripped.startswith("{") or stripped.startswith("["):
        return _load_json_records(text, label), "json"
    return _load_csv_records(text, label), "csv"


def _load_json_records(text: str, label: str) -> list[dict]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return _load_ndjson(text, label)
    return _coerce_json_document(data, label)


def _load_ndjson(text: str, label: str) -> list[dict]:
    records: list[dict] = []
    saw_payload = False
    for lineno, line in enumerate(text.splitlines(), start=1):
        line = line.strip()
        if not line:
            continue
        saw_payload = True
        try:
            item = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ParseError(f"{label}: invalid JSON on line {lineno}") from exc
        if not isinstance(item, dict):
            raise ParseError(f"{label}: line {lineno} is not a JSON object")
        records.append(item)
    if not saw_payload:
        return []
    return records


def _coerce_json_document(data: object, label: str) -> list[dict]:
    if isinstance(data, list):
        return _require_objects(data, label)
    if isinstance(data, dict):
        value = _ci_get(data, "value")
        if isinstance(value, list):
            return _require_objects(value, label)
        return [data]
    raise ParseError(f"{label}: unsupported JSON document")


def _require_objects(items: list, label: str) -> list[dict]:
    records: list[dict] = []
    for index, item in enumerate(items):
        if not isinstance(item, dict):
            raise ParseError(f"{label}: item {index} is not a JSON object")
        records.append(item)
    return records


def _load_csv_records(text: str, label: str) -> list[dict]:
    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames:
        raise ParseError(f"{label}: CSV has no header row")
    records: list[dict] = []
    for row in reader:
        if row is None:
            continue
        cleaned = {
            (key or "").strip(): (value.strip() if isinstance(value, str) else value)
            for key, value in row.items()
            if key is not None
        }
        if any(value not in (None, "") for value in cleaned.values()):
            records.append(cleaned)
    return records


def _sniff(records: list[dict], label: str) -> str:
    found: list[str] = []
    for record in records[:50]:
        kind = _sniff_record(record)
        if kind and kind not in found:
            found.append(kind)
    if not found:
        raise ParseError(f"{label}: could not detect log type; pass --log-type")
    if len(found) > 1:
        raise ParseError(f"{label}: mixed Entra ID and Okta records; pass --log-type")
    return found[0]


def _sniff_record(record: dict) -> str | None:
    keys = {str(key).strip().lower() for key in record}
    if "eventtype" in keys or "actor.alternateid" in keys or (
        "actor" in keys and ("outcome" in keys or "client" in keys or "published" in keys)
    ):
        return "okta"
    entra_keys = {
        "userprincipalname",
        "createddatetime",
        "timegenerated",
        "user principal name",
        "status.errorcode",
        "resulttype",
        "date (utc)",
    }
    if keys & entra_keys:
        return "entra"
    if "status" in keys and ("ipaddress" in keys or "userdisplayname" in keys):
        return "entra"
    if "outcome.result" in keys and "published" in keys:
        return "okta"
    return None


def _convert(records: list[dict], source: str, label: str) -> list[SignInEvent]:
    events: list[SignInEvent] = []
    for index, record in enumerate(records, start=1):
        row_label = f"{label}: record {index}"
        if source == "entra":
            event = _convert_entra(record, row_label)
        elif source == "okta":
            event = _convert_okta(record, row_label)
        else:
            raise ParseError(f"unsupported log type {source!r}")
        if event is not None:
            events.append(event)
    return events


def _convert_entra(record: dict, label: str) -> SignInEvent | None:
    username = _scalar(_ci_get(record, *_ENTRA_USER_KEYS))
    source_ip = _scalar(_ci_get(record, *_IP_KEYS))
    timestamp_raw = _scalar(_ci_get(record, *_ENTRA_TIME_KEYS))
    if not username or not source_ip or timestamp_raw in (None, ""):
        return None
    code = _dig(record, "status", "errorCode")
    if code is None:
        code = _scalar(_ci_get(record, *_ENTRA_CODE_KEYS))
    text_result = _scalar(_ci_get(record, *_TEXT_RESULT_KEYS))
    outcome = _classify(code, text_result)
    if outcome is None:
        return None
    success, result = outcome
    return SignInEvent(
        timestamp=parse_timestamp(timestamp_raw, label),
        username=str(username).strip().lower(),
        source_ip=str(source_ip).strip(),
        success=success,
        log_source="entra",
        result=result,
    )


def _convert_okta(record: dict, label: str) -> SignInEvent | None:
    event_type = _scalar(_ci_get(record, "eventType", "event_type"))
    if not _is_okta_auth(None if event_type is None else str(event_type)):
        return None
    username = _dig(record, "actor", "alternateId")
    if username is None:
        username = _scalar(_ci_get(record, *_OKTA_USER_KEYS))
    source_ip = _dig(record, "client", "ipAddress")
    if source_ip is None:
        source_ip = _scalar(_ci_get(record, *_IP_KEYS))
    timestamp_raw = _scalar(_ci_get(record, *_OKTA_TIME_KEYS))
    if not username or not source_ip or timestamp_raw in (None, ""):
        return None
    outcome_result = _dig(record, "outcome", "result")
    if outcome_result is None:
        outcome_result = _scalar(_ci_get(record, "outcome.result", "outcome", "result", "Status"))
    classified = _classify(None, outcome_result)
    if classified is None:
        return None
    success, result = classified
    return SignInEvent(
        timestamp=parse_timestamp(timestamp_raw, label),
        username=str(username).strip().lower(),
        source_ip=str(source_ip).strip(),
        success=success,
        log_source="okta",
        result=result,
    )


def _is_okta_auth(event_type: str | None) -> bool:
    if event_type is None:
        return True
    lowered = event_type.strip().lower()
    if not lowered:
        return True
    return lowered in _OKTA_AUTH_EVENTS


def _classify(code: object, text: object) -> tuple[bool, str] | None:
    """Return ``(success, result)`` or ``None`` when the outcome is unknown."""

    if _is_numeric(code):
        assert code is not None
        numeric = float(str(code).strip()) if not isinstance(code, (int, float)) else float(code)
        result = str(int(numeric)) if numeric.is_integer() else str(code).strip()
        return numeric == 0.0, result
    if text is None:
        return None
    if isinstance(text, (dict, list)):
        return None
    rendered = str(text).strip()
    if not rendered:
        return None
    lowered = rendered.lower()
    if lowered in _SUCCESS_TEXT:
        return True, rendered
    if lowered in _FAILURE_TEXT:
        return False, rendered
    if _is_numeric(rendered):
        numeric = float(rendered)
        result = str(int(numeric)) if numeric.is_integer() else rendered
        return numeric == 0.0, result
    return None


def _is_numeric(value: object) -> bool:
    if isinstance(value, bool) or value is None:
        return False
    if isinstance(value, (int, float)):
        return True
    if isinstance(value, str):
        try:
            float(value.strip())
        except ValueError:
            return False
        return value.strip() != ""
    return False


def parse_timestamp(value: object, label: str) -> datetime:
    """Parse an Entra or Okta timestamp and return an aware UTC datetime."""

    if not isinstance(value, str):
        raise ParseError(f"{label}: invalid timestamp {value!r}")
    text = value.strip()
    match = _TIMESTAMP.match(text)
    if match:
        prefix = match.group("prefix").replace(" ", "T")
        fraction = match.group("fraction") or ""
        if fraction:
            prefix = f"{prefix}.{(fraction + '000000')[:6]}"
        tz = match.group("tz") or ""
        if tz in {"Z", "z"}:
            tz = "+00:00"
        elif len(tz) == 5 and tz[0] in "+-":
            tz = f"{tz[:3]}:{tz[3:]}"
        try:
            parsed = datetime.fromisoformat(prefix + tz)
        except ValueError as exc:
            raise ParseError(f"{label}: invalid timestamp {value!r}") from exc
    else:
        parsed = None
        for fmt in (
            "%m/%d/%Y %I:%M:%S %p",
            "%m/%d/%Y %H:%M:%S",
            "%Y-%m-%d %H:%M:%S",
            "%Y/%m/%d %H:%M:%S",
            "%d/%m/%Y %H:%M:%S",
        ):
            try:
                parsed = datetime.strptime(text, fmt)
                break
            except ValueError:
                continue
        if parsed is None:
            raise ParseError(f"{label}: invalid timestamp {value!r}")
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _ci_get(record: dict, *names: str) -> object:
    if not isinstance(record, dict):
        return None
    lowered = {str(key).strip().lower(): value for key, value in record.items()}
    for name in names:
        if name.lower() in lowered:
            value = lowered[name.lower()]
            if value not in (None, ""):
                return value
    return None


def _dig(record: dict, *path: str) -> object:
    current: object = record
    for part in path:
        if not isinstance(current, dict):
            return None
        match = None
        for key, value in current.items():
            if str(key).lower() == part.lower():
                match = value
                break
        if match in (None, ""):
            return None
        current = match
    return current


def _scalar(value: object) -> object:
    if isinstance(value, (dict, list)):
        return None
    return value
