"""Rules that read the IAM credential report: root keys and MFA, console MFA, key age, and
credentials nobody uses.

Ages are measured from when the report was generated, not from today, so scanning an old export
gives the same answer every time.
"""

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta

from auditor.findings import Check, Finding, NotChecked, Rule, Severity
from auditor.loader import CREDENTIAL_REPORT, Export
from auditor.models import CredentialReportRow

KEY_MAX_AGE = timedelta(days=90)
UNUSED_AFTER = timedelta(days=45)

ROOT_ACCESS_KEY = Rule(
    id="IAM-001",
    title="Root user has an active access key",
    severity=Severity.CRITICAL,
    why="A root access key can do anything in the account, and no policy can limit it. "
    "If it leaks, the account is lost.",
    fix="Delete the root user's access keys (signed in as root: Security credentials, Access "
    "keys). Use IAM roles or users for anything that needs keys.",
    needs=(CREDENTIAL_REPORT,),
    cis="1.3",
)

ROOT_NO_MFA = Rule(
    id="IAM-002",
    title="Root user has no MFA",
    severity=Severity.CRITICAL,
    why="Without MFA, the root password alone gives full control of the account.",
    fix="Turn on MFA for the root user, preferably a hardware key or passkey, and keep it "
    "somewhere safe.",
    needs=(CREDENTIAL_REPORT,),
    cis="1.4",
)

CONSOLE_NO_MFA = Rule(
    id="IAM-003",
    title="Console user without MFA",
    severity=Severity.HIGH,
    why="A user who signs in with only a password can be taken over by a phished or reused "
    "password.",
    fix="Require MFA for this user, or remove the console password if they don't need it.",
    needs=(CREDENTIAL_REPORT,),
    cis="1.9",
)

OLD_ACCESS_KEY = Rule(
    id="IAM-004",
    title="Active access key not rotated in 90 days",
    severity=Severity.MEDIUM,
    why="Long-lived keys end up in old laptops, scripts and logs. The longer a key lives, the "
    "more places it may have leaked to.",
    fix="Create a new key, move whatever uses the old one over, then deactivate and delete the "
    "old key. Better still, replace the key with a role.",
    needs=(CREDENTIAL_REPORT,),
    cis="1.13",
)

UNUSED_CREDENTIAL = Rule(
    id="IAM-005",
    title="Password or access key unused for 45 days",
    severity=Severity.MEDIUM,
    why="A credential nobody uses is still a way in, and nobody would notice it being used.",
    fix="Remove the console password or deactivate the key. If it turns out to be needed, it "
    "can be turned back on.",
    needs=(CREDENTIAL_REPORT,),
    cis="1.11",
)


def _report(export: Export) -> list[CredentialReportRow]:
    if export.credential_report is None:
        raise NotChecked("the credential report wasn't loaded")
    return export.credential_report


def _root(export: Export) -> CredentialReportRow:
    for row in _report(export):
        if row.is_root:
            return row
    raise NotChecked("the credential report has no root row")


def _report_time(export: Export) -> datetime:
    manifest = export.manifest
    return manifest.credential_report_generated_at or manifest.collected_at


def _utc(moment: datetime) -> datetime:
    # The report writes +00:00 offsets. A time without one is read as UTC rather than crashing
    # the comparison.
    return moment if moment.tzinfo else moment.replace(tzinfo=UTC)


def _date(moment: datetime | None) -> str:
    return "never" if moment is None else _utc(moment).strftime("%Y-%m-%d")


def _keys(row: CredentialReportRow) -> Iterator[tuple[int, datetime | None, datetime | None]]:
    """Active keys only: (key number, last rotated, last used)."""
    if row.access_key_1_active:
        yield 1, row.access_key_1_last_rotated, row.access_key_1_last_used_date
    if row.access_key_2_active:
        yield 2, row.access_key_2_last_rotated, row.access_key_2_last_used_date


def root_access_key(export: Export) -> Iterator[Finding]:
    root = _root(export)
    for number, rotated, used in _keys(root):
        yield Finding(
            rule=ROOT_ACCESS_KEY,
            resource=root.arn,
            detail=f"Root access key {number} is active.",
            key=f"access_key_{number}",
            evidence={
                f"access_key_{number}_active": "true",
                f"access_key_{number}_last_rotated": _date(rotated),
                f"access_key_{number}_last_used_date": _date(used),
            },
        )


def root_no_mfa(export: Export) -> Iterator[Finding]:
    root = _root(export)
    if not root.mfa_active:
        yield Finding(
            rule=ROOT_NO_MFA,
            resource=root.arn,
            detail="The root user has no MFA device.",
            evidence={"mfa_active": "false"},
        )


def console_no_mfa(export: Export) -> Iterator[Finding]:
    for row in _report(export):
        if not row.is_root and row.password_enabled and not row.mfa_active:
            yield Finding(
                rule=CONSOLE_NO_MFA,
                resource=row.arn,
                detail=f"{row.user} can sign in to the console with only a password.",
                evidence={
                    "password_enabled": "true",
                    "mfa_active": "false",
                    "password_last_used": _date(row.password_last_used),
                },
            )


def old_access_key(export: Export) -> Iterator[Finding]:
    now = _report_time(export)
    for row in _report(export):
        if row.is_root:
            continue  # IAM-001 already reports any active root key.
        for number, rotated, _ in _keys(row):
            if rotated is None or now - _utc(rotated) <= KEY_MAX_AGE:
                continue
            days = (now - _utc(rotated)).days
            yield Finding(
                rule=OLD_ACCESS_KEY,
                resource=row.arn,
                detail=f"{row.user}'s access key {number} was last rotated {days} days ago.",
                key=f"access_key_{number}",
                evidence={f"access_key_{number}_last_rotated": _date(rotated)},
            )


def unused_credential(export: Export) -> Iterator[Finding]:
    now = _report_time(export)

    def idle_days(used: datetime | None, since: datetime | None) -> int | None:
        """Days since the later of last use and when the credential was set, if over 45, so
        a new or just-reset credential isn't stale."""
        known = [_utc(moment) for moment in (used, since) if moment is not None]
        if not known or now - max(known) <= UNUSED_AFTER:
            return None
        return (now - max(known)).days

    def how(used: datetime | None, days: int) -> str:
        if used is None:
            return f"was never used, and was set {days} days ago"
        return f"was last used {days} days ago"

    for row in _report(export):
        if row.is_root:
            continue
        password_set = row.password_last_changed or row.user_creation_time
        days = idle_days(row.password_last_used, password_set)
        if row.password_enabled and days is not None:
            yield Finding(
                rule=UNUSED_CREDENTIAL,
                resource=row.arn,
                detail=f"{row.user}'s console password {how(row.password_last_used, days)}.",
                key="password",
                evidence={
                    "password_last_used": _date(row.password_last_used),
                    "password_last_changed": _date(row.password_last_changed),
                    "user_creation_time": _date(row.user_creation_time),
                },
            )
        for number, rotated, used in _keys(row):
            days = idle_days(used, rotated)
            if days is not None:
                yield Finding(
                    rule=UNUSED_CREDENTIAL,
                    resource=row.arn,
                    detail=f"{row.user}'s access key {number} {how(used, days)}.",
                    key=f"access_key_{number}",
                    evidence={
                        f"access_key_{number}_last_used_date": _date(used),
                        f"access_key_{number}_last_rotated": _date(rotated),
                    },
                )


CHECKS = [
    Check(ROOT_ACCESS_KEY, root_access_key),
    Check(ROOT_NO_MFA, root_no_mfa),
    Check(CONSOLE_NO_MFA, console_no_mfa),
    Check(OLD_ACCESS_KEY, old_access_key),
    Check(UNUSED_CREDENTIAL, unused_credential),
]
