"""Policy parsers normalizing vendor configs into BlastProof IR."""

from blastproof.parsers.base import detect_format, parse_file
from blastproof.parsers.iptables import parse_iptables_save
from blastproof.parsers.kubernetes import parse_kubernetes_yaml
from blastproof.parsers.nftables import parse_nftables_json
from blastproof.parsers.terraform import parse_terraform_plan

__all__ = [
    "detect_format",
    "parse_file",
    "parse_iptables_save",
    "parse_kubernetes_yaml",
    "parse_nftables_json",
    "parse_terraform_plan",
]
