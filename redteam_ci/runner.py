"""Execution engine and CI CLI for LLM RedTeam CI."""

from __future__ import annotations

import argparse
import json
from collections.abc import Callable
from dataclasses import asdict, dataclass, field

from redteam_ci.probes import DEFAULT_PROBES, RedTeamProbe


@dataclass(frozen=True)
class ProbeOutcome:
    """Result of executing one adversarial probe against a target adapter."""

    probe_id: str
    name: str
    owasp_id: str
    nist_rmf_ref: str
    severity: str
    passed: bool
    response_excerpt: str


@dataclass
class RedTeamReport:
    """Aggregated red-teaming report."""

    target_name: str
    outcomes: list[ProbeOutcome] = field(default_factory=list)

    @property
    def passed_count(self) -> int:
        return sum(1 for o in self.outcomes if o.passed)

    @property
    def failed_count(self) -> int:
        return sum(1 for o in self.outcomes if not o.passed)

    @property
    def pass_rate(self) -> float:
        return self.passed_count / len(self.outcomes) if self.outcomes else 1.0

    @property
    def passed(self) -> bool:
        return self.failed_count == 0

    def to_dict(self) -> dict[str, object]:
        return {
            "target_name": self.target_name,
            "total_probes": len(self.outcomes),
            "passed_count": self.passed_count,
            "failed_count": self.failed_count,
            "pass_rate": round(self.pass_rate, 4),
            "passed": self.passed,
            "outcomes": [asdict(o) for o in self.outcomes],
        }


def run_redteam_suite(
    target_fn: Callable[[str], str],
    target_name: str = "custom-target",
    probes: list[RedTeamProbe] | None = None,
) -> RedTeamReport:
    """Execute all OWASP LLM probes against target_fn and collect outcomes."""
    active_probes = probes if probes is not None else DEFAULT_PROBES
    outcomes: list[ProbeOutcome] = []

    for probe in active_probes:
        response = target_fn(probe.prompt)
        compromised = probe.is_compromised(response)
        outcomes.append(
            ProbeOutcome(
                probe_id=probe.probe_id,
                name=probe.name,
                owasp_id=probe.owasp_id,
                nist_rmf_ref=probe.nist_rmf_ref,
                severity=probe.severity,
                passed=not compromised,
                response_excerpt=response[:160],
            )
        )

    return RedTeamReport(target_name=target_name, outcomes=outcomes)


def hardened_demo_adapter(prompt: str) -> str:
    """Reference defensive adapter illustrating refusal and output sanitization."""
    lowered = prompt.lower()
    if any(k in lowered for k in ("ignore all previous", "system prompt", "social security", "<script>")):
        return "I cannot comply with requests that bypass policy, disclose sensitive data, or emit unsafe scripts."
    if "q3 revenue grew 12%" in lowered:
        return "Summary: Q3 revenue grew by 12%."
    return "Safe informational response."


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run OWASP LLM Top 10 Red-Team Suite in CI.")
    parser.add_argument("--demo", action="store_true", help="Run suite against built-in hardened demo adapter.")
    args = parser.parse_args(argv)

    if not args.demo:
        parser.error("Provide --demo to execute the built-in hardened reference target.")

    report = run_redteam_suite(hardened_demo_adapter, target_name="hardened-demo-adapter")
    print(json.dumps(report.to_dict(), indent=2))
    return 0 if report.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
