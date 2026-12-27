"""Reproducible Z3 benchmark harness capturing hardware and version specs."""

from __future__ import annotations

import os
import platform
import random
import sys
import time
from typing import Any, ClassVar

import pydantic
import z3

from blastproof.engine.asymmetry import check_asymmetry
from blastproof.engine.audit import audit_group
from blastproof.engine.diff import diff_groups
from blastproof.engine.invariants import verify_invariants
from blastproof.engine.models import EngineConfig, InvariantKind, InvariantSet, InvariantSpec
from blastproof.ir.models import (
    Action,
    Direction,
    EvaluationMode,
    NormalizedRule,
    PolicyGroup,
    PolicySet,
    Protocol,
    SourceRef,
)
from blastproof.ir.normalize import make_ip_selector, make_port_selector


def _detect_ram_gb() -> float | None:
    """Best-effort physical memory detection using stdlib only."""
    try:
        if sys.platform == "win32":
            import ctypes

            class MEMORYSTATUSEX(ctypes.Structure):
                _fields_: ClassVar[list[tuple[str, Any]]] = [
                    ("dwLength", ctypes.c_ulong),
                    ("dwMemoryLoad", ctypes.c_ulong),
                    ("ullTotalPhys", ctypes.c_ulonglong),
                    ("ullAvailPhys", ctypes.c_ulonglong),
                    ("ullTotalPageFile", ctypes.c_ulonglong),
                    ("ullAvailPageFile", ctypes.c_ulonglong),
                    ("ullTotalVirtual", ctypes.c_ulonglong),
                    ("ullAvailVirtual", ctypes.c_ulonglong),
                    ("sullAvailExtendedVirtual", ctypes.c_ulonglong),
                ]

            stat = MEMORYSTATUSEX()
            stat.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):
                return float(round(stat.ullTotalPhys / (1024**3), 2))
        elif hasattr(os, "sysconf"):
            pages = os.sysconf("SC_PHYS_PAGES")
            page_size = os.sysconf("SC_PAGE_SIZE")
            if pages > 0 and page_size > 0:
                return round((pages * page_size) / (1024**3), 2)
    except Exception:
        return None
    return None


def collect_environment_specs() -> dict[str, Any]:
    """Return hardware and software version metadata for benchmark reproducibility."""
    return {
        "os": platform.platform(),
        "machine": platform.machine(),
        "processor": platform.processor() or "unknown",
        "cpu_count": os.cpu_count(),
        "ram_gb": _detect_ram_gb(),
        "python": platform.python_version(),
        "z3_solver": z3.get_version_string(),
        "pydantic": pydantic.__version__,
    }


def generate_synthetic_policy(rule_count: int, *, seed: int = 42) -> tuple[PolicyGroup, PolicyGroup]:
    """Generate a deterministic pair of synthetic FIRST_MATCH_WINS PolicyGroups."""
    rng = random.Random(seed)
    rules: list[NormalizedRule] = []
    common_ports = [22, 53, 80, 443, 3306, 5432, 6379, 8080, 8200, 8443, 9090]

    for i in range(rule_count):
        subnet_b = rng.randint(0, 254)
        dst_b = rng.randint(0, 254)
        prefix = rng.choice([16, 20, 24, 28, 32])
        src_ip = make_ip_selector([f"10.{subnet_b}.{rng.randint(0, 254)}.0/{prefix}"])
        dst_ip = make_ip_selector([f"10.{dst_b}.{rng.randint(0, 254)}.0/{prefix}"])
        proto = rng.choice([Protocol.TCP, Protocol.TCP, Protocol.TCP, Protocol.UDP, Protocol.ICMP])
        if proto is Protocol.ICMP:
            dst_port = make_port_selector(None)
        elif rng.random() < 0.2:
            p_lo = rng.choice([1024, 8000, 20000, 32768])
            dst_port = make_port_selector([(p_lo, p_lo + rng.randint(10, 500))])
        else:
            dst_port = make_port_selector([rng.choice(common_ports)])

        direction = Direction.INGRESS if i % 2 == 0 else Direction.EGRESS
        action = Action.ALLOW if rng.random() < 0.7 else Action.DENY

        rules.append(
            NormalizedRule(
                id=f"bench-r{i:04d}",
                order=i,
                priority=(i + 1) * 10,
                direction=direction,
                action=action,
                stateful=False,
                src_ip=src_ip,
                dst_ip=dst_ip,
                dst_port=dst_port,
                protocol=proto,
                source_ref=SourceRef(file="synthetic", line=i + 1, parser="synthetic"),
            )
        )

    # Inject a realistic shadowed rule and an unshadow trap if size permits.
    if rule_count >= 10:
        rules[2] = rules[2].model_copy(
            update={
                "src_ip": make_ip_selector(["10.10.0.0/16"]),
                "dst_ip": make_ip_selector(["10.20.0.0/16"]),
                "dst_port": make_port_selector([5432]),
                "protocol": Protocol.TCP,
                "direction": Direction.INGRESS,
                "action": Action.DENY,
            }
        )
        rules[5] = rules[5].model_copy(
            update={
                "src_ip": make_ip_selector(["10.10.1.0/24"]),
                "dst_ip": make_ip_selector(["10.20.1.0/24"]),
                "dst_port": make_port_selector([5432]),
                "protocol": Protocol.TCP,
                "direction": Direction.INGRESS,
                "action": Action.ALLOW,
            }
        )

    before = PolicyGroup(
        id="bench-group",
        name=f"Synthetic {rule_count} rules",
        evaluation_mode=EvaluationMode.FIRST_MATCH_WINS,
        default_action=Action.DENY,
        stateful=False,
        rules=tuple(rules),
    )

    # Mutate two rules to produce a realistic PR diff.
    after_rules = list(rules)
    if rule_count >= 4:
        after_rules[-1] = after_rules[-1].model_copy(
            update={
                "action": Action.ALLOW,
                "src_ip": make_ip_selector(["0.0.0.0/0"]),
                "dst_ip": make_ip_selector(["10.20.1.10/32"]),
                "dst_port": make_port_selector([5432]),
                "protocol": Protocol.TCP,
                "direction": Direction.INGRESS,
            }
        )
        after_rules[1] = after_rules[1].model_copy(update={"enabled": False})

    after = before.model_copy(update={"rules": tuple(after_rules)})
    return before, after


def run_benchmark_suite(
    sizes: tuple[int, ...] = (50, 200, 1000),
    *,
    config: EngineConfig | None = None,
) -> dict[str, Any]:
    """Run Z3 audit, diff, asymmetry, and invariant benchmarks across rule counts."""
    cfg = config or EngineConfig(
        timeout_ms=5000,
        max_witnesses_per_pair=4,
        total_witness_cap=64,
        check_unshadow_traps=True,
    )
    rows: list[dict[str, Any]] = []

    inv_set = InvariantSet(
        invariants=(
            InvariantSpec(
                id="no-inet-db",
                description="No internet ingress to DB 5432",
                kind=InvariantKind.MUST_BLOCK,
                src_ip="0.0.0.0/0",
                dst_ip="10.20.1.10/32",
                dst_port=5432,
                protocol=Protocol.TCP,
                direction=Direction.INGRESS,
                target_group_id="bench-group",
            ),
        )
    )

    for size in sizes:
        t_gen = time.perf_counter()
        before, after = generate_synthetic_policy(size)
        gen_ms = round((time.perf_counter() - t_gen) * 1000.0, 2)

        audit_res = audit_group(before, config=cfg)
        diff_res = diff_groups(before, after, config=cfg)
        asym_res = check_asymmetry(before, config=cfg)
        inv_res = verify_invariants(PolicySet(name="bench", groups=(after,)), inv_set, config=cfg)

        rows.append(
            {
                "rules": size,
                "generate_ms": gen_ms,
                "audit_ms": audit_res.solve_time_ms,
                "audit_shadowed": len(audit_res.shadowed_rules),
                "audit_traps": len(audit_res.unshadow_traps),
                "audit_truncated": audit_res.truncated,
                "diff_ms": diff_res.solve_time_ms,
                "diff_allowed": len(diff_res.newly_allowed),
                "diff_blocked": len(diff_res.newly_blocked),
                "diff_truncated": diff_res.truncated,
                "asymmetry_ms": asym_res.solve_time_ms,
                "asymmetry_findings": len(asym_res.findings),
                "invariants_ms": inv_res.solve_time_ms,
                "unknown_queries": (
                    audit_res.unknown_queries
                    + diff_res.unknown_queries
                    + asym_res.unknown_queries
                    + inv_res.unknown_queries
                ),
            }
        )

    return {
        "environment": collect_environment_specs(),
        "config": cfg.model_dump(),
        "results": rows,
    }


def format_benchmark_report(report: dict[str, Any]) -> str:
    """Format a benchmark report as clean Markdown."""
    env = report["environment"]
    lines = [
        "### Benchmark Environment",
        f"- **OS:** `{env['os']}` ({env['machine']})",
        f"- **CPU:** `{env['processor']}` ({env['cpu_count']} logical cores)",
        f"- **RAM:** `{env['ram_gb']} GB`" if env.get("ram_gb") else "- **RAM:** `unknown`",
        f"- **Python:** `{env['python']}` | **z3-solver:** `{env['z3_solver']}` | **pydantic:** `{env['pydantic']}`",
        "",
        "| Rules | Audit (ms) | Diff (ms) | Asymmetry (ms) | Invariants (ms) | Shadowed | Traps | Unknowns |",
        "| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for r in report["results"]:
        lines.append(
            f"| {r['rules']} | {r['audit_ms']:.2f} | {r['diff_ms']:.2f} | "
            f"{r['asymmetry_ms']:.2f} | {r['invariants_ms']:.2f} | "
            f"{r['audit_shadowed']} | {r['audit_traps']} | {r['unknown_queries']} |"
        )
    return "\n".join(lines)


if __name__ == "__main__":
    print(format_benchmark_report(run_benchmark_suite()))
