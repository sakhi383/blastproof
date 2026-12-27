"""Benchmark smoke tests verifying hardware/version metadata and real Z3 timings."""

from __future__ import annotations

import pytest
from blastproof.engine.benchmarks import (
    collect_environment_specs,
    format_benchmark_report,
    run_benchmark_suite,
)


@pytest.mark.benchmark
def test_benchmark_suite_50_rules_smoke() -> None:
    report = run_benchmark_suite(sizes=(50,))
    env = report["environment"]
    assert env["python"]
    assert env["z3_solver"]
    assert env["os"]
    assert len(report["results"]) == 1
    row = report["results"][0]
    assert row["rules"] == 50
    assert row["audit_ms"] > 0
    assert row["diff_ms"] > 0
    assert row["unknown_queries"] == 0
    md = format_benchmark_report(report)
    assert "| 50 |" in md
    assert "z3-solver:" in md


def test_environment_specs_populated() -> None:
    specs = collect_environment_specs()
    assert specs["cpu_count"] is None or specs["cpu_count"] >= 1
    assert isinstance(specs["pydantic"], str)
