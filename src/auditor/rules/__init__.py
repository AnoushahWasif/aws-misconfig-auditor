from auditor.findings import Check
from auditor.rules import credentials

ALL_CHECKS: list[Check] = [*credentials.CHECKS]
