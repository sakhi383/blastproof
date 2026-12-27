# Contributing to BlastProof

Thanks for your interest in contributing. BlastProof verifies firewall and network-policy changes with the Z3 SMT solver, so pull requests are held to strict soundness and typing standards.

## Local Setup

Requirements:
- Python **3.12+** (tested in CI on `3.12` and `3.13`)
- Node.js **22** + `npm` (for `frontend/`)
- Docker Desktop (optional, for testing container builds)

```bash
git clone https://github.com/sakhi383/blastproof.git
cd blastproof

python -m venv .venv
source .venv/bin/activate   # Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -e ".[dev]"

cd frontend
npm install --no-audit --no-fund
cd ..
```

## Required Checks Before Opening a PR

Run all four checks locally and keep them passing with zero errors:

```bash
ruff check blastproof tests scripts
mypy blastproof tests
python -m pytest -v
cd frontend && npm run build
```

When changing verification logic or performance-sensitive code (`blastproof/engine/`), also include updated timings from:

```bash
python -m blastproof.engine.benchmarks
```

## Soundness & Engineering Expectations

- **Never mock Z3 in verification tests.** Every test in `tests/test_engine_core.py`, `tests/test_edge_cases.py`, `tests/test_ai_loop.py`, and parser recall tests must assert against the real Z3 solver.
- **Never skip negated rules or silently drop unsupported constructs.** In pre-filters (like `audit.py` overlap slicing and `asymmetry.py` protocol slicing), always keep `negated=True`, `protocol_negated=True`, and `protocol=ANY` rules conservatively. Unsupported vendor syntax must emit explicit `warnings` rather than silently defaulting to allow/deny.
- **Fail closed on malformed inputs.** Invalid JSON, YAML, or unrecognized policy formats must raise `ValueError` (CLI exit code `2`).
- **Keep port constraints guarded to TCP/UDP (6/17).** ICMP rules must never match L4 ports or swap ports during return-path checks.
- **AI stays strictly behind Z3.** Features in `blastproof/ai/` may only consume structured Z3-verified JSON and must re-verify full candidate `PolicySet`s against unmodified `invariants.yaml`.
- **Keep telemetry streaming.** PCAP readers must use `scapy.utils.PcapReader` (never `rdpcap()`).

## Roadmap & Good First Issues

Looking for a place to start? Pick up one of these scoped areas (check the `good first issue` label on GitHub):

1. **IPv6 `BitVec(128)` IR + parser + Z3 encoder support** — extend `IPv4Interval` / `IPSelector`, `encoder.py`, and parsers (`iptables`/`ip6tables`, `nftables`, Terraform `ipv6_cidr_blocks`, K8s `ipBlock`) while keeping IPv4 performance unchanged.
2. **Additional vendor firewall parsers** — add parsers under `blastproof/parsers/` (e.g., Palo Alto PAN-OS XML/CLI, FortiGate, Juniper Junos, or Cisco ASA/IOS) mapping into `PolicyGroup` with explicit warnings for unsupported constructs and fixture tests.
3. **eBPF / Cilium Hubble flow-log importer** — add a JSON-lines importer in `blastproof/telemetry/` normalizing Hubble flows (`source`/`destination`, `IP`, `l4`, `verdict`, `traffic_direction`) into `FlowRecord`s for direct correlation with Z3 diffs.

## Pull Request Checklist

- Add targeted tests (including edge cases and negative controls where relevant).
- Keep CLI JSON/SARIF stdout pure (no Rich markup or ANSI escape codes).
- Update `README.md` if you add a parser, CLI flag, or output format.
