from auditor.findings import Check
from auditor.rules import credentials, policies

ALL_CHECKS: list[Check] = [*credentials.CHECKS, *policies.CHECKS]
