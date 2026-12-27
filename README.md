# BlastProof

[![CI](https://github.com/sakhi383/blastproof/actions/workflows/ci.yml/badge.svg)](https://github.com/sakhi383/blastproof/actions/workflows/ci.yml)
[![Python 3.12 | 3.13](https://img.shields.io/badge/python-3.12%20%7C%203.13-3776ab.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

**Pre-flight firewall & network-policy blast-radius verifier and packet-level root-cause debugger — mathematically proven by Z3.**

![BlastProof Dashboard Preview](docs/demo-screenshot.png)

> **Core Thesis (Design Rule #1):** Never let an LLM guess whether a network policy change is safe. Every reachability, shadowing, redundancy, asymmetry, and blast-radius claim in BlastProof is proven by the **Z3 SMT solver** over a normalized packet-space IR with concrete counterexample packets. Any AI/LLM remediation feature consumes *only* Z3-verified JSON outputs — and every AI-proposed patch is re-verified by Z3 in a closed feedback loop against the original unmodified invariants before it is surfaced.

---

## Problem Statement

Firewall and network-policy outages happen because engineers review syntax diffs (Terraform plans, Kubernetes YAML, `iptables-save`, `nftables` JSON), not **packet-space semantics**:

- Deleting a 0-hit `DENY` rule silently **unshadows** a legacy `ALLOW 0.0.0.0/0 -> 5432` rule below it.
- Adding an outbound allow to a stateless AWS NACL without an ephemeral ingress rule creates an **asymmetric return drop** (or blocks ICMP Type 3 Code 4, causing a PMTUD black hole).
- Removing an active SG rule looks harmless in a PR diff until production payment flows hit an implicit deny.
- On the wire, diagnosing whether a failure is a policy drop, PMTUD black hole, SNI reset, TLS interception, or split-horizon DNS mismatch takes hours of manual packet hunting.

BlastProof solves both sides deterministically with real SMT proofs, streaming telemetry correlation, and wire-level PCAP diagnostics.

---

## Architecture

```mermaid
flowchart LR
    subgraph Inputs["Inputs (Multi-Vendor)"]
        TF["Terraform Plan JSON\n(AWS SG / VPC SG Rule / NACL)"]
        K8S["Kubernetes NetworkPolicy\n+ Pod/NS Inventory YAML"]
        IPT["iptables-save (INPUT/\nOUTPUT/FORWARD) & nftables -j"]
        TEL["Telemetry: PCAP (PcapReader),\nZeek conn.log, VPC Flow v2-v5"]
        INV["invariants.yaml\n(must_block / must_allow)"]
    end

    subgraph Core["Normalized IR & Z3 Engine"]
        PAR["Fail-Closed Parsers\n(blastproof/parsers/)"]
        IR["Normalized Policy IR\nPolicyGroup & PolicyPath\n(blastproof/ir/)"]
        Z3["Z3 SMT Engine (BitVec)\ndiff · audit · asymmetry · invariants\n(blastproof/engine/)"]
    end

    subgraph Analysis["Correlation, Wire Debug & Grounded AI"]
        CORR["Strict-Precedence Correlator\n(blastproof/telemetry/)"]
        DIAG["Single-Pass PCAP Debugger\nPolicy · PMTUD · TLS · DNS\n(blastproof/diagnose/)"]
        AI["Closed-Loop AI Copilot\nOllama / OpenAI / --no-ai\nZ3_VERIFIED / REJECTED_BY_SOLVER"]
    end

    subgraph Interfaces["Outputs & UX"]
        CLI["Typer + Rich CLI\nJSON · SARIF 2.1.0 · Markdown"]
        API["FastAPI Backend\n+ Security Controls (25 MB, CORS)"]
        UI["React + TS + React Flow\nDark-Mode Dashboard"]
        GHA["GitHub Action (action.yml)\nPR Gate + Code Scanning SARIF"]
    end

    TF & K8S & IPT --> PAR --> IR --> Z3
    INV --> Z3
    TEL --> CORR
    Z3 --> CORR
    TEL --> DIAG
    IR --> DIAG
    Z3 & CORR --> AI
    AI -->|"Re-verify full PolicySet\nagainst original invariants"| Z3
    Z3 & CORR & DIAG & AI --> CLI & API
    API --> UI
    CLI --> GHA
```

---

## Real Z3 Benchmarks

Reproduce anytime with:

```bash
python -m blastproof.engine.benchmarks
```

### Benchmark Environment
- **OS:** `Windows-11-10.0.26300-SP0` (AMD64)
- **CPU:** `AMD64 Family 25 Model 68 Stepping 1, AuthenticAMD` (16 logical cores)
- **RAM:** `15.31 GB`
- **Python:** `3.13.9` | **z3-solver:** `5.5.0` | **pydantic:** `2.13.5`

| Rules | Audit (ms) | Diff (ms) | Asymmetry (ms) | Invariants (ms) | Shadowed | Traps | Unknowns |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 50 | 113.67 | 136.27 | 199.05 | 54.42 | 1 | 1 | 0 |
| 200 | 475.71 | 505.75 | 756.75 | 199.62 | 1 | 1 | 0 |
| 1000 | 3552.77 | 4672.50 | 3599.80 | 931.38 | 1 | 1 | 0 |

### Engineering Optimization Wins (Before → After Profiling)
- **`audit.py` (8.1× faster at 200 rules):** Replaced a global root-level 1,000-rule Tseitin chain with sound per-rule overlap-slice encoding inside a single reused `z3.Solver` (`push()`/`pop()`). Dropped 200-rule audit from **3,454.8 ms → 424.7 ms** and brought 1,000-rule audit from **>70 s timeout → 3.1–3.6 s** with zero unknowns (negated IP/port/protocol selectors never skip early-exit).
- **`asymmetry.py` (4.4× faster at 200 rules, 3.4× faster at 1,000 rules):** Profiling showed 72.3% of time (`12.3 s` of `17.0 s`) was redundant Python Z3 AST re-encoding across 6 solvers / 12 `encode_group()` calls. Switching to a single reused `z3.Solver` (`push()`/`pop()`) with sound `(direction, protocol)` slicing dropped 200-rule asymmetry from **2,660.5 ms → 601.6 ms** (756.8 ms in fresh full-suite run above) and 1,000-rule asymmetry from **13,704.4 ms → 4,088.3 ms** (3,599.8 ms in fresh run above) with identical findings and zero unknowns.

---

## Quickstart

### Option 1: Docker Compose (API + React Flow UI)

```bash
docker compose up --build
# Open http://localhost:8000 (API docs at http://localhost:8000/docs)

# Optional: include local Ollama profile for AI-assisted patch proposals
docker compose --profile ai up --build
```

### Option 2: Local CLI

```bash
pip install -e ".[dev]"

# Audit a Terraform plan (AWS SGs + stateless NACL)
blastproof audit fixtures/enterprise_before/tfplan.json -i fixtures/enterprise_before/sg_inventory.json

# Pre-flight PR diff with invariants + AWS VPC Flow Log correlation
blastproof diff \
  --before fixtures/enterprise_before/tfplan.json \
  --after fixtures/enterprise_after/tfplan.json \
  -i fixtures/enterprise_before/sg_inventory.json \
  --invariants fixtures/invariants.yaml \
  --traffic fixtures/traffic/vpc_flow.log

# Output pure SARIF 2.1.0 or Markdown PR comment
blastproof diff ... --format sarif --output blastproof.sarif
blastproof diff ... --format markdown

# Wire-level PCAP root-cause diagnosis
blastproof diagnose fixtures/diagnose/pmtud_black_hole.pcap
blastproof diagnose fixtures/diagnose/tls12_interception.pcap --trusted-ca fixtures/diagnose/trusted_ca.pem

# Strictly offline remediation summary (zero network calls)
blastproof fix \
  --before fixtures/enterprise_before/tfplan.json \
  --after fixtures/enterprise_after/tfplan.json \
  -i fixtures/enterprise_before/sg_inventory.json \
  --invariants fixtures/invariants.yaml \
  --no-ai

# Start FastAPI + React UI server locally
blastproof serve --host 127.0.0.1 --port 8000
```

### Deterministic CI Exit Codes

| Exit Code | Meaning |
| ---: | --- |
| `0` | Clean — no findings, all invariants passed, or AI patch `Z3_VERIFIED` |
| `1` | Findings detected — shadowed rules, unshadow traps, asymmetry, invariant violations, actionable PCAP faults, or AI patch `REJECTED_BY_SOLVER` |
| `2` | Input/runtime error — missing file, malformed JSON/YAML, unrecognized policy format, K8s manifest resolving 0 pods without `--inventory`, or solver configuration error |

---

## GitHub Action (`action.yml`)

```yaml
name: BlastProof PR Gate
permissions:
  contents: read
  security-events: write

jobs:
  verify-policy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: ./
        with:
          before: fixtures/enterprise_before/tfplan.json
          after: fixtures/enterprise_after/tfplan.json
          inventory: fixtures/enterprise_before/sg_inventory.json
          invariants: fixtures/invariants.yaml
          traffic: fixtures/traffic/vpc_flow.log
          sarif-output: blastproof-results.sarif
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: blastproof-results.sarif
```

---

## Repository Highlights

- **Normalized Policy IR (`blastproof/ir/`):** Pydantic v2 schema with `@model_validator` invariants, `PolicyPath` multi-layer & dual-endpoint K8s modeling, CIDR interval subtraction, and exact `policyTypes` inference.
- **Parsers (`blastproof/parsers/`):** Fail-closed parsers for `iptables-save` (separate `INPUT`/`OUTPUT`/`FORWARD`, `-j`/`-g`/`RETURN`, cycle detection, `LOG`/`REJECT`, `conntrack`), `nftables -j`, Terraform plan JSON (inline + standalone SG/VPC SG rules + NACLs + ICMP type/code mapping + SG-to-SG inventory), and Kubernetes `NetworkPolicy` YAML (`from`/`to` OR, `podSelector`+`namespaceSelector` AND, `endPort`, `ipBlock.except`).
- **Telemetry Correlator (`blastproof/telemetry/`):** Streaming `PcapReader`, Zeek `conn.log` (TSV & JSON), AWS VPC Flow Logs v2–v5 (`NODATA`/`SKIPDATA` handling), and strict risk precedence (`UNSHADOWS_DANGEROUS_RULE` > `BLOCKS_ACTIVE_TRAFFIC` > `EXPANDS_EXPOSURE` > `SAFE_COVERED_EQUIVALENT` > `SAFE_ZERO_OBSERVED_IMPACT`).
- **Wire-Level Root-Cause Debugger (`blastproof/diagnose/`):** Single-pass streaming PCAP diagnosis for policy drops, asymmetric returns, PMTUD black holes (with negative control), TLS SNI resets, TLS Alerts, TLS 1.2 cert validation (`--trusted-ca`), honest TLS 1.3 encrypted-cert notice, and DNS timeout/NXDOMAIN/SERVFAIL/split-horizon discrepancies.
- **Grounded AI Copilot (`blastproof/ai/`):** Ollama / OpenAI-compatible / `--no-ai` offline mode with closed-loop Z3 re-verification (≤2 retries) that rejects silently dropped groups/paths or mutated `invariants`.
- **Web UI (`frontend/`):** React 18 + TypeScript + Vite + Tailwind + `@xyflow/react` dark-mode dashboard with Before/After Reachability Graph, Shadowed-Rule Cascade Table, Packet Counterexample Inspector, Scenario/Upload Switcher, and PCAP Root-Cause Timeline.
- **Security Controls (`blastproof/api/`):** 25 MB upload cap (`413`), strict path-traversal rejection (`400`), temp file cleanup in `try/finally`, and explicit env-configured CORS (no wildcard `*` with credentials).

---

## Honest Limitations

- **IPv4 scope:** The current BitVec IR encodes IPv4 (`32-bit`). IPv6 frames and rules are explicitly counted/skipped with parser warnings rather than silently misrepresented.
- **TLS 1.3 passive inspection:** TLS 1.3 encrypts the `Certificate` handshake message on the wire. BlastProof detects `ServerHello` TLS 1.3 negotiation and emits an explicit `tls_13_encrypted_cert_notice` instead of pretending to validate the issuer.
- **NAT, conntrack & ephemeral ports:** Asymmetry checks use a configurable ephemeral port range (`1024..65535` by default; pass AWS `32768..65535` when modeling Linux/NAT gateways). Complex SNAT/DNAT rewriting (`*nat` table) and stateful ALG helpers are flagged as skipped/out-of-scope rather than guessed.
- **L7 & vendor-specific match modules:** Unsupported `iptables` match modules (e.g., `-m limit`, `-m string`, `-m owner`), unresolved SG-to-SG references, and non-terminating `LOG`/`NFLOG`/`AUDIT` targets emit explicit warnings so blind spots are always visible.
- **Equivalence-class caps:** Large policies enforce `timeout_ms`, `max_witnesses_per_pair`, and `total_witness_cap`. When caps are hit, results explicitly report `truncated: true` and `unknown_queries`.
