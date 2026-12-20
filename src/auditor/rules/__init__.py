from auditor.findings import Check
from auditor.rules import cloudtrail, credentials, network, policies, s3, trust

ALL_CHECKS: list[Check] = [
    *credentials.CHECKS,
    *policies.CHECKS,
    *trust.CHECKS,
    *s3.CHECKS,
    *network.CHECKS,
    *cloudtrail.CHECKS,
]
