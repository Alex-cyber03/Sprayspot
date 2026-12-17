"""Render Sigma rules that mirror the active sprayspot thresholds.

Sigma's aggregation syntax cannot express a per-account cap directly. The
emitted rule counts failed sign-ins grouped by source IP, and the description
plus the ``sprayspot-*`` comments record the distinct-account minimum, the
window, and the per-account cap the SIEM should enforce.
"""

from __future__ import annotations

import json

from sprayspot.models import DetectionConfig

_RULE_DATE = "2026-12-17"
_ENTRA_ID = "c4e1a7b2-6d58-4f0a-9c33-8b1d2e5f7041"
_OKTA_ID = "d19b6e44-2a07-4c8e-b516-3f0a9d8c7e62"

_ENTRA_SELECTION = (
    "    ResultType:",
    "      - 50126  # invalid username or password",
    "      - 50034  # user account does not exist",
    "      - 50053  # account locked",
    "      - 50055  # password expired",
    "      - 50056  # invalid or null password",
)
_OKTA_SELECTION = (
    "    eventType: user.session.start",
    "    outcome.result: FAILURE",
)


def render_sigma(config: DetectionConfig, source: str) -> str:
    """Return one Sigma rule for ``entra`` or ``okta``."""

    if source == "entra":
        return _render(
            config,
            title="Microsoft Entra ID Password Spraying",
            rule_id=_ENTRA_ID,
            product_name="Microsoft Entra ID",
            product="azure",
            service="signinlogs",
            selection=_ENTRA_SELECTION,
            count_field="UserPrincipalName",
            group_field="IPAddress",
        )
    if source == "okta":
        return _render(
            config,
            title="Okta Password Spraying",
            rule_id=_OKTA_ID,
            product_name="Okta",
            product="okta",
            service="okta",
            selection=_OKTA_SELECTION,
            count_field="actor.alternateId",
            group_field="client.ipAddress",
        )
    raise ValueError(f"unsupported sigma source {source!r}")


def render_sigma_documents(config: DetectionConfig, source: str) -> str:
    """Return one rule, or both rules when ``source`` is ``auto``."""

    if source == "auto":
        return render_sigma(config, "entra") + "---\n" + render_sigma(config, "okta")
    if source not in {"entra", "okta"}:
        raise ValueError(f"unsupported sigma source {source!r}")
    return render_sigma(config, source)


def _render(
    config: DetectionConfig,
    *,
    title: str,
    rule_id: str,
    product_name: str,
    product: str,
    service: str,
    selection: tuple[str, ...],
    count_field: str,
    group_field: str,
) -> str:
    description = (
        f"A single source IP failed {product_name} sign-in against at least "
        f"{config.min_accounts} distinct accounts within {config.window_minutes} minutes, "
        f"with at most {config.max_attempts_per_account} failed attempts against any one "
        f"account. A source that exceeds the per-account cap is brute force, not password "
        f"spraying. Treat a later success from the same IP against a targeted account as "
        f"a higher-severity follow-up."
    )
    lines = [
        f"title: {title}",
        f"id: {rule_id}",
        "status: experimental",
        f"description: {json.dumps(description)}",
        "author: Sprayspot contributors",
        f"date: {_RULE_DATE}",
        "tags:",
        "  - attack.credential_access",
        "  - attack.t1110.003",
        "logsource:",
        f"  product: {product}",
        f"  service: {service}",
        "detection:",
        "  credential_failure:",
        *selection,
        (
            f"  condition: credential_failure | count({count_field}) by {group_field} "
            f">= {config.min_accounts}"
        ),
        f"  timeframe: {config.window_minutes}m",
        "level: medium",
        "falsepositives:",
        "  - Shared network egress where many unrelated users mistype passwords",
        "  - Misconfigured clients retrying a small set of accounts",
        f"# sprayspot-window-minutes: {config.window_minutes}",
        f"# sprayspot-min-accounts: {config.min_accounts}",
        f"# sprayspot-max-attempts-per-account: {config.max_attempts_per_account}",
    ]
    return "\n".join(lines) + "\n"
