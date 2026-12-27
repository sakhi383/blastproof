"""Closed-loop AI Copilot tests backed by the real Z3 solver."""

from __future__ import annotations

import json
from collections.abc import Sequence

from blastproof.ai import VerificationStatus, run_copilot_fix
from blastproof.engine import InvariantKind, InvariantSet, InvariantSpec
from blastproof.ir import (
    Action,
    Direction,
    EvaluationMode,
    NormalizedRule,
    PolicyGroup,
    PolicySet,
    Protocol,
    SourceRef,
    make_ip_selector,
    make_port_selector,
)


class _FakeProvider:
    def __init__(self, responses: Sequence[str]) -> None:
        self._responses = list(responses)
        self.prompts_seen: list[str] = []

    @property
    def name(self) -> str:
        return "fake-deterministic"

    def complete_json(self, system_prompt: str, user_prompt: str) -> str:
        self.prompts_seen.append(user_prompt)
        idx = min(len(self.prompts_seen) - 1, len(self._responses) - 1)
        return self._responses[idx]


def _base_scenario() -> tuple[PolicySet, PolicySet, InvariantSet, PolicySet]:
    src = SourceRef(file="nacl.tf", line=1, parser="synthetic")
    safe_group = PolicyGroup(
        id="nacl-db",
        name="nacl-db",
        evaluation_mode=EvaluationMode.FIRST_MATCH_WINS,
        default_action=Action.DENY,
        rules=(
            NormalizedRule(
                id="allow-pay-db",
                order=0,
                priority=10,
                direction=Direction.INGRESS,
                action=Action.ALLOW,
                src_ip=make_ip_selector(["10.30.0.0/24"]),
                dst_port=make_port_selector([5432]),
                protocol=Protocol.TCP,
                source_ref=src,
            ),
        ),
    )
    bad_group = safe_group.model_copy(
        update={
            "rules": (
                *safe_group.rules,
                NormalizedRule(
                    id="bad-inet-db",
                    order=1,
                    priority=20,
                    direction=Direction.INGRESS,
                    action=Action.ALLOW,
                    src_ip=make_ip_selector(["203.0.113.0/24"]),
                    dst_port=make_port_selector([5432]),
                    protocol=Protocol.TCP,
                    source_ref=src,
                ),
            )
        }
    )
    invs = InvariantSet(
        invariants=(
            InvariantSpec(
                id="no-inet-db",
                kind=InvariantKind.MUST_BLOCK,
                src_ip="203.0.113.0/24",
                dst_port=5432,
                protocol=Protocol.TCP,
                direction=Direction.INGRESS,
                target_group_id="nacl-db",
            ),
            InvariantSpec(
                id="pay-must-reach-db",
                kind=InvariantKind.MUST_ALLOW,
                src_ip="10.30.0.10/32",
                dst_port=5432,
                protocol=Protocol.TCP,
                direction=Direction.INGRESS,
                target_group_id="nacl-db",
            ),
        )
    )
    return (
        PolicySet(name="before", groups=(safe_group,)),
        PolicySet(name="after", groups=(bad_group,)),
        invs,
        PolicySet(name="fixed", groups=(safe_group,)),
    )


def _cand_json(pset: PolicySet, summary: str = "least-privilege fix") -> str:
    return json.dumps(
        {
            "summary": summary,
            "pr_comment_markdown": f"### Fix\n{summary}",
            "rollback_snippet": "git revert HEAD",
            "proposed_policy_set": pset.model_dump(mode="json"),
        }
    )


def test_copilot_accepts_verified_patch_attempt_1() -> None:
    before, after, invs, fixed = _base_scenario()
    provider = _FakeProvider([_cand_json(fixed, "Removed 203.0.113.0/24 DB allow")])
    res = run_copilot_fix(before, after, invs, provider, max_retries=2)
    assert res.final_status is VerificationStatus.Z3_VERIFIED
    assert len(res.attempts) == 1
    assert res.attempts[0].status is VerificationStatus.Z3_VERIFIED
    assert res.verified_candidate is not None


def test_copilot_rejects_unsafe_then_verifies_on_retry() -> None:
    before, after, invs, fixed = _base_scenario()
    # Attempt 1 leaves bad rule in place -> Z3 rejects with counterexample -> Attempt 2 fixes it!
    provider = _FakeProvider([_cand_json(after, "noop"), _cand_json(fixed, "removed bad rule")])
    res = run_copilot_fix(before, after, invs, provider, max_retries=2)
    assert res.final_status is VerificationStatus.Z3_VERIFIED
    assert len(res.attempts) == 2
    assert res.attempts[0].status is VerificationStatus.REJECTED_BY_SOLVER
    assert res.attempts[0].counterexamples
    # Counterexample feedback must have been forwarded to retry prompt.
    assert "REJECTED_BY_SOLVER" in provider.prompts_seen[1]
    assert "no-inet-db" in provider.prompts_seen[1]
    assert res.attempts[1].status is VerificationStatus.Z3_VERIFIED


def test_copilot_rejects_persistently_unsafe_patch_after_max_retries() -> None:
    before, after, invs, _ = _base_scenario()
    provider = _FakeProvider([_cand_json(after, "still unsafe")])
    res = run_copilot_fix(before, after, invs, provider, max_retries=2)
    assert res.final_status is VerificationStatus.REJECTED_BY_SOLVER
    assert len(res.attempts) == 3  # attempt 1 + 2 retries
    assert res.verified_candidate is None
    assert all(a.status is VerificationStatus.REJECTED_BY_SOLVER for a in res.attempts)


def test_copilot_rejects_dropped_group_and_mutated_invariants() -> None:
    before, after, invs, fixed = _base_scenario()
    dropped = PolicySet(name="dropped", groups=())
    mutated = json.loads(_cand_json(fixed, "sneaky"))
    mutated["invariants"] = {"version": "1.0", "invariants": []}

    provider = _FakeProvider([
        _cand_json(dropped, "dropped group"),
        json.dumps(mutated),
        _cand_json(fixed, "clean fix"),
    ])
    res = run_copilot_fix(before, after, invs, provider, max_retries=2)
    assert res.final_status is VerificationStatus.Z3_VERIFIED
    assert len(res.attempts) == 3
    assert "dropped PolicyGroup" in res.attempts[0].rejection_reasons[0]
    assert "mutate immutable invariants" in res.attempts[1].rejection_reasons[0]
