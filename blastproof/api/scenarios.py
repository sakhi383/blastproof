"""Discovery of real on-disk demo scenarios and diagnostic PCAP fixtures."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from blastproof.api.security import validate_safe_id


def _resolve_root_dir() -> Path:
    env_fixtures = os.getenv("BLASTPROOF_FIXTURES_DIR")
    if env_fixtures:
        return Path(env_fixtures).resolve().parent
    cwd_fixtures = Path.cwd() / "fixtures"
    if cwd_fixtures.is_dir():
        return Path.cwd().resolve()
    return Path(__file__).resolve().parent.parent.parent


ROOT_DIR = _resolve_root_dir()
FIXTURES_DIR = (
    Path(os.environ["BLASTPROOF_FIXTURES_DIR"]).resolve()
    if os.getenv("BLASTPROOF_FIXTURES_DIR")
    else ROOT_DIR / "fixtures"
)
DIAGNOSE_DIR = FIXTURES_DIR / "diagnose"


@dataclass(frozen=True)
class DemoScenario:
    id: str
    name: str
    format: str
    description: str
    before_path: Path
    after_path: Path
    inventory_path: Path | None = None
    invariants_path: Path | None = None
    traffic_path: Path | None = None


def list_scenarios() -> list[DemoScenario]:
    """Return all built-in demo scenarios whose files exist on disk."""
    candidates = [
        DemoScenario(
            id="enterprise-terraform",
            name="Enterprise AWS (Terraform SG + NACL)",
            format="terraform",
            description="145 normalized rules across VPC SGs and stateless NACL with shadowed rules, unshadow-on-delete trap, asymmetric return bug, and DB exposure regression.",
            before_path=FIXTURES_DIR / "enterprise_before" / "tfplan.json",
            after_path=FIXTURES_DIR / "enterprise_after" / "tfplan.json",
            inventory_path=FIXTURES_DIR / "enterprise_before" / "sg_inventory.json",
            invariants_path=FIXTURES_DIR / "invariants.yaml",
            traffic_path=FIXTURES_DIR / "traffic" / "vpc_flow.log",
        ),
        DemoScenario(
            id="enterprise-k8s",
            name="Enterprise Kubernetes NetworkPolicies",
            format="kubernetes",
            description="Multi-namespace pod-to-pod dual-endpoint policies with AND/OR selectors, ipBlock.except, endPort, and DB isolation regression.",
            before_path=FIXTURES_DIR / "enterprise_before" / "networkpolicies.yaml",
            after_path=FIXTURES_DIR / "enterprise_after" / "networkpolicies.yaml",
            inventory_path=FIXTURES_DIR / "enterprise_before" / "k8s_inventory.yaml",
            invariants_path=FIXTURES_DIR / "invariants.yaml",
            traffic_path=FIXTURES_DIR / "traffic" / "conn.log",
        ),
        DemoScenario(
            id="enterprise-iptables",
            name="Host iptables-save (filter table)",
            format="iptables",
            description="Separate INPUT/OUTPUT/FORWARD groups with user chains, -j/-g/RETURN, LOG pass-through, conntrack, and shadowed rule.",
            before_path=FIXTURES_DIR / "enterprise_before" / "iptables.rules",
            after_path=FIXTURES_DIR / "enterprise_after" / "iptables.rules",
            traffic_path=FIXTURES_DIR / "traffic" / "enterprise.pcap",
        ),
        DemoScenario(
            id="enterprise-nftables",
            name="Host nftables JSON",
            format="nftables",
            description="nft -j list ruleset with prefix/negation matches, counter/log pass-through, and ct state.",
            before_path=FIXTURES_DIR / "enterprise_before" / "nftables.json",
            after_path=FIXTURES_DIR / "enterprise_after" / "nftables.json",
        ),
    ]
    return [c for c in candidates if c.before_path.is_file() and c.after_path.is_file()]


def get_scenario(scenario_id: str) -> DemoScenario:
    safe_id = validate_safe_id(scenario_id, label="scenario_id")
    for s in list_scenarios():
        if s.id == safe_id:
            return s
    raise KeyError(f"Unknown scenario_id: {safe_id}")


def list_diagnose_pcaps() -> list[str]:
    if not DIAGNOSE_DIR.is_dir():
        return []
    return sorted(p.name for p in DIAGNOSE_DIR.glob("*.pcap") if p.is_file())
