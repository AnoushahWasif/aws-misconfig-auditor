"""Score the rules on held-out exports built from CloudGoat scenarios (ARCHITECTURE, Evaluation).

    uv run python -m evaluation.rules_eval

Each evaluation/heldout/<scenario>.json holds an export and the findings it should produce, labelled
from the Terraform and the rule table without looking at the rule code. A finding matches a label
when the rule id and the resource ARN are the same.
"""

import argparse
import hashlib
import json
import tempfile
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from auditor.findings import Finding, run_checks
from auditor.loader import load_export
from auditor.rules import ALL_CHECKS

HERE = Path(__file__).parent
RULE_IDS = sorted({check.rule.id for check in ALL_CHECKS})
COLLECTED_AT = "2026-12-17T10:00:00Z"

type Pair = tuple[str, str]  # (rule id, resource ARN)


class CaseError(Exception):
    pass


@dataclass(frozen=True)
class Label:
    rule: str
    resource: str
    because: str
    needs_review: bool = False
    uncertain: bool = False  # the labeller wasn't sure the rule table covers it


@dataclass(frozen=True)
class Case:
    scenario: str
    account_id: str
    regions: list[str]
    files: dict[str, Any]
    labels: list[Label]
    not_represented: list[str]


@dataclass
class Score:
    true_positives: int = 0
    false_positives: int = 0
    misses: int = 0

    @property
    def used(self) -> bool:
        return bool(self.true_positives or self.false_positives or self.misses)

    @property
    def precision(self) -> float | None:
        found = self.true_positives + self.false_positives
        return self.true_positives / found if found else None

    @property
    def recall(self) -> float | None:
        expected = self.true_positives + self.misses
        return self.true_positives / expected if expected else None


@dataclass
class CaseResult:
    scenario: str
    expected: set[Pair]
    found: set[Pair]
    flagged: set[Pair] = field(default_factory=set)  # found and marked needs review
    not_checked: list[str] = field(default_factory=list)

    @property
    def missed(self) -> set[Pair]:
        return self.expected - self.found

    @property
    def extra(self) -> set[Pair]:
        return self.found - self.expected


def load_case(path: Path) -> Case:
    data = json.loads(path.read_text(encoding="utf-8"))
    try:
        labels = [
            Label(
                rule=item["rule"],
                resource=item["resource"],
                because=item["because"],
                needs_review=bool(item.get("needs_review", False)),
                uncertain=bool(item.get("uncertain", False)),
            )
            for item in data["labels"]
        ]
        case = Case(
            scenario=data["scenario"],
            account_id=data["account_id"],
            regions=data["regions"],
            files=data["files"],
            labels=labels,
            not_represented=data.get("not_represented", []),
        )
    except (KeyError, TypeError) as e:
        raise CaseError(f"{path.name}: missing or wrong field {e}") from None
    unknown = sorted({label.rule for label in labels} - set(RULE_IDS))
    if unknown:
        raise CaseError(f"{path.name}: labels name rules that don't exist: {', '.join(unknown)}")
    return case


def write_export(case: Case, root: Path) -> Path:
    """The case's files plus a manifest whose hashes match them, as the collector would write it."""
    hashes = {}
    for rel, content in case.files.items():
        data = content.encode() if isinstance(content, str) else json.dumps(content).encode()
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        hashes[rel] = hashlib.sha256(data).hexdigest()
    manifest = {
        "format": 1,
        "account_id": case.account_id,
        "partition": "aws",
        "regions": case.regions,
        "collected_at": COLLECTED_AT,
        "tool_version": "0.1.0",
        "credential_report_generated_at": COLLECTED_AT,
        "files": hashes,
    }
    (root / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    return root


def pairs(findings: Iterable[Finding]) -> set[Pair]:
    return {(f.rule.id, f.resource) for f in findings}


def run_case(case: Case) -> CaseResult:
    with tempfile.TemporaryDirectory() as tmp:
        export = load_export(write_export(case, Path(tmp)))
    result = run_checks(export, ALL_CHECKS)
    return CaseResult(
        scenario=case.scenario,
        expected={(label.rule, label.resource) for label in case.labels},
        found=pairs(result.findings),
        flagged=pairs(f for f in result.findings if f.needs_review),
        not_checked=[f"{s.rule.id}: {s.reason}" for s in result.not_checked],
    )


def score(results: Sequence[CaseResult]) -> dict[str, Score]:
    scores = {rule: Score() for rule in RULE_IDS}
    for result in results:
        for rule, _ in result.expected & result.found:
            scores[rule].true_positives += 1
        for rule, _ in result.extra:
            scores[rule].false_positives += 1
        for rule, _ in result.missed:
            scores[rule].misses += 1
    return scores


def _ratio(value: float | None) -> str:
    return "n/a" if value is None else f"{value:.0%}"


def markdown(cases: Sequence[Case], results: Sequence[CaseResult]) -> str:
    scores = score(results)
    total = Score(
        sum(s.true_positives for s in scores.values()),
        sum(s.false_positives for s in scores.values()),
        sum(s.misses for s in scores.values()),
    )
    lines = [
        "# Rules on held-out CloudGoat exports",
        "",
        f"{len(cases)} scenarios from RhinoSecurityLabs/cloudgoat (BSD-3-Clause), "
        "turned into exports and "
        f"labelled from the Terraform and the rule table without reading the rule code: "
        f"{total.true_positives + total.misses} labelled findings.",
        "",
        f"Overall: precision {_ratio(total.precision)}, recall {_ratio(total.recall)} "
        f"({total.true_positives} found, {total.false_positives} extra, {total.misses} missed).",
        "",
        "| Rule | Found | Extra | Missed | Precision | Recall |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    for rule, s in scores.items():
        if s.used:
            lines.append(
                f"| {rule} | {s.true_positives} | {s.false_positives} | {s.misses} "
                f"| {_ratio(s.precision)} | {_ratio(s.recall)} |"
            )
    unused = [rule for rule, s in scores.items() if not s.used]
    if unused:
        lines += ["", f"Not exercised by any scenario: {', '.join(unused)}."]
    lines += ["", "## Per scenario", ""]
    by_name = {case.scenario: case for case in cases}
    for result in results:
        case = by_name[result.scenario]
        lines.append(f"### {result.scenario}")
        lines.append("")
        lines.append(f"{len(result.expected)} labelled, {len(result.found)} found.")
        reasons = {(label.rule, label.resource): label for label in case.labels}
        for rule, resource in sorted(result.missed):
            label = reasons[(rule, resource)]
            unsure = " (label marked uncertain)" if label.uncertain else ""
            lines.append(f"- Missed {rule} on `{resource}`{unsure}: {label.because}")
        for rule, resource in sorted(result.extra):
            lines.append(f"- Extra {rule} on `{resource}`")
        review = {pair for pair, label in reasons.items() if label.needs_review}
        for rule, resource in sorted((review ^ result.flagged) & result.found & result.expected):
            wanted = "needs review" if (rule, resource) in review else "a definite finding"
            lines.append(f"- {rule} on `{resource}` was found, but the label says {wanted}")
        lines.append("")
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m evaluation.rules_eval")
    parser.add_argument("--cases", type=Path, default=HERE / "heldout")
    parser.add_argument("--out", type=Path, default=HERE / "RULES.md")
    args = parser.parse_args(argv)
    cases = [load_case(p) for p in sorted(args.cases.glob("*.json"))]
    if not cases:
        parser.error(f"no cases in {args.cases}")
    results = [run_case(case) for case in cases]
    args.out.write_text(markdown(cases, results), encoding="utf-8", newline="\n")
    total = score(results)
    print(
        f"{len(cases)} cases: "
        f"{sum(s.true_positives for s in total.values())} found, "
        f"{sum(s.false_positives for s in total.values())} extra, "
        f"{sum(s.misses for s in total.values())} missed"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
