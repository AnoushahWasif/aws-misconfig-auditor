"""Security groups that accept traffic from the whole internet.

Only inbound rules with a 0.0.0.0/0 or ::/0 source count. Whether the group is attached to
anything isn't in the export, so an unused open group is reported too.
"""

from collections.abc import Callable, Iterator
from dataclasses import dataclass

from auditor.findings import Check, Finding, NotChecked, Rule, Severity
from auditor.loader import Export
from auditor.models import IpPermission, SecurityGroup

ADMIN_PORTS = Rule(
    id="NET-001",
    title="SSH or RDP open to the internet",
    severity=Severity.HIGH,
    why="Remote admin ports open to everyone get scanned within minutes and brute-forced all day. "
    "One weak password or unpatched service is enough.",
    fix="Remove the 0.0.0.0/0 and ::/0 rules. Use Systems Manager Session Manager or EC2 "
    "Instance Connect, or allow only your own IP range.",
    needs=(),
    cis="5.3 (IPv4), 5.4 (IPv6)",
)

ALL_PORTS = Rule(
    id="NET-002",
    title="Every port open to the internet",
    severity=Severity.CRITICAL,
    why="Every service on the instance, including ones meant only for localhost or the VPC, can be "
    "reached by anyone.",
    fix="Replace the rule with the few ports that need to be public, usually 443 behind a load "
    "balancer.",
    needs=(),
)

RISKY_PORTS = Rule(
    id="NET-003",
    title="High-risk port open to the internet",
    severity=Severity.HIGH,
    why="Databases, file sharing, mail and dashboards on these ports are common targets, and many "
    "ship with weak or no authentication.",
    fix="Remove the public rule and reach the service from inside the VPC, through a VPN, or "
    "through a load balancer that only exposes what's needed.",
    needs=(),
)

WORLD = {"0.0.0.0/0", "::/0"}
REMOTE_ADMIN = {22: "SSH", 3389: "RDP"}
# Security Hub EC2.19's list, without 22 and 3389, which NET-001 covers.
HIGH_RISK = {
    20: "FTP data",
    21: "FTP",
    23: "Telnet",
    25: "SMTP",
    110: "POP3",
    135: "RPC",
    143: "IMAP",
    445: "SMB",
    1433: "SQL Server",
    1434: "SQL Server browser",
    3000: "dev servers",
    3306: "MySQL",
    4333: "mSQL",
    5000: "dev servers",
    5432: "PostgreSQL",
    5500: "VNC",
    5601: "Kibana",
    8080: "HTTP proxy",
    8088: "HTTP alt",
    8888: "HTTP alt",
    9200: "OpenSearch",
    9300: "OpenSearch",
}
PROTOCOLS = {"tcp": "tcp", "6": "tcp", "udp": "udp", "17": "udp", "-1": "all"}


@dataclass(frozen=True)
class _Open:
    protocol: str
    low: int
    high: int
    source: str

    @property
    def everything(self) -> bool:
        return self.protocol == "all" or (self.low, self.high) == (0, 65535)

    def covers(self, port: int) -> bool:
        return self.low <= port <= self.high

    def describe(self) -> str:
        if self.protocol == "all":
            return f"all traffic from {self.source}"
        if self.low == self.high:
            return f"{self.protocol} {self.low} from {self.source}"
        return f"{self.protocol} {self.low}-{self.high} from {self.source}"


def _open_rules(group: SecurityGroup) -> list[_Open]:
    found: list[_Open] = []
    for permission in group.ip_permissions:
        protocol = PROTOCOLS.get(permission.ip_protocol.lower())
        if protocol is None:
            continue  # ICMP and other protocols have no ports to reach.
        low, high = _ports(permission, protocol)
        sources = [r.cidr_ip for r in permission.ip_ranges] + [
            r.cidr_ipv6 for r in permission.ipv6_ranges
        ]
        found.extend(_Open(protocol, low, high, s) for s in sources if s in WORLD)
    return found


def _ports(permission: IpPermission, protocol: str) -> tuple[int, int]:
    if protocol == "all" or permission.from_port is None or permission.to_port is None:
        return 0, 65535
    return permission.from_port, permission.to_port


def _groups(export: Export) -> Iterator[tuple[str, SecurityGroup]]:
    if not export.security_groups:
        raise NotChecked("no region's security groups were loaded")
    for region, groups in sorted(export.security_groups.items()):
        for group in groups.security_groups:
            yield region, group


def _arn(export: Export, region: str, group: SecurityGroup) -> str:
    partition = export.manifest.partition
    return f"arn:{partition}:ec2:{region}:{group.owner_id}:security-group/{group.group_id}"


def _finding(
    rule: Rule, export: Export, region: str, group: SecurityGroup, rules: list[_Open], what: str
) -> Finding:
    return Finding(
        rule=rule,
        resource=_arn(export, region, group),
        detail=f"Security group {group.group_id} in {region} opens {what} to the internet.",
        evidence={f"rule {i}": r.describe() for i, r in enumerate(rules, 1)},
    )


def all_ports(export: Export) -> Iterator[Finding]:
    for region, group in _groups(export):
        wide = [r for r in _open_rules(group) if r.everything]
        if wide:
            yield _finding(ALL_PORTS, export, region, group, wide, "every port")


def _port_check(rule: Rule, ports: dict[int, str]) -> Callable[[Export], Iterator[Finding]]:
    def check(export: Export) -> Iterator[Finding]:
        for region, group in _groups(export):
            rules = _open_rules(group)
            if any(r.everything for r in rules):
                continue  # NET-002 already reports this group.
            hits = [r for r in rules if any(r.covers(port) for port in ports)]
            if not hits:
                continue
            names = sorted({f"{ports[p]} ({p})" for r in hits for p in ports if r.covers(p)})
            yield _finding(rule, export, region, group, hits, ", ".join(names))

    return check


CHECKS = [
    Check(ADMIN_PORTS, _port_check(ADMIN_PORTS, REMOTE_ADMIN)),
    Check(ALL_PORTS, all_ports),
    Check(RISKY_PORTS, _port_check(RISKY_PORTS, HIGH_RISK)),
]
