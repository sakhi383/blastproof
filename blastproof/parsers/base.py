"""Common parser dispatch and fail-closed format auto-detection."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Literal

import yaml

from blastproof.ir.models import PolicySet

ParserFormat = Literal["iptables", "nftables", "terraform", "kubernetes"]


def detect_format(path: Path, text: str | None = None) -> ParserFormat:
    """Detect policy format from filename and content; fail closed on malformed JSON/YAML."""
    content = text if text is not None else path.read_text(encoding="utf-8")
    stripped = content.lstrip()
    suffix = path.suffix.lower()

    if not stripped:
        raise ValueError(f"Policy file '{path.name}' is empty")

    if suffix in (".yaml", ".yml"):
        try:
            docs = list(yaml.safe_load_all(content))
        except yaml.YAMLError as exc:
            raise ValueError(f"Malformed YAML in '{path.name}': {exc}") from exc
        if not any(isinstance(d, dict) for d in docs):
            raise ValueError(f"YAML file '{path.name}' does not contain any mapping documents")
        return "kubernetes"

    if suffix == ".json":
        try:
            obj = json.loads(content)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Malformed JSON in '{path.name}': {exc}") from exc
        if not isinstance(obj, dict):
            raise ValueError(f"JSON policy file '{path.name}' must contain a top-level object")
        if "nftables" in obj:
            return "nftables"
        if "planned_values" in obj or "resource_changes" in obj or "format_version" in obj:
            return "terraform"
        raise ValueError(
            f"Unrecognized JSON policy format in '{path.name}' "
            "(expected nftables 'nftables' or Terraform 'planned_values'/'resource_changes')"
        )

    if stripped.startswith(("apiVersion:", "---")):
        try:
            docs = list(yaml.safe_load_all(content))
        except yaml.YAMLError as exc:
            raise ValueError(f"Malformed YAML in '{path.name}': {exc}") from exc
        if any(isinstance(d, dict) for d in docs):
            return "kubernetes"

    if stripped.startswith("{"):
        try:
            obj = json.loads(content)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Malformed JSON in '{path.name}': {exc}") from exc
        if isinstance(obj, dict):
            if "nftables" in obj:
                return "nftables"
            if "planned_values" in obj or "resource_changes" in obj or "format_version" in obj:
                return "terraform"
        raise ValueError(f"Unrecognized JSON policy format in '{path.name}'")

    # Require at least one iptables-save structural token so garbage files fail closed.
    has_ipt_syntax = any(
        line.strip().startswith(("*", ":", "-A ", "--append "))
        for line in content.splitlines()
        if line.strip() and not line.strip().startswith("#")
    )
    if not has_ipt_syntax:
        raise ValueError(
            f"Unrecognized policy format in '{path.name}' "
            "(no valid iptables-save, nftables JSON, Terraform plan JSON, or Kubernetes YAML directives found)"
        )
    return "iptables"


def parse_file(
    path: str | Path,
    *,
    fmt: ParserFormat | None = None,
    inventory_path: str | Path | None = None,
    name: str | None = None,
) -> PolicySet:
    """Parse a policy file into a normalized PolicySet (fail closed on malformed inputs)."""
    file_path = Path(path)
    text = file_path.read_text(encoding="utf-8")
    resolved_fmt = fmt or detect_format(file_path, text)

    if resolved_fmt == "iptables":
        from blastproof.parsers.iptables import parse_iptables_save

        return parse_iptables_save(text, source_file=str(file_path), name=name or file_path.stem)

    if resolved_fmt == "nftables":
        from blastproof.parsers.nftables import parse_nftables_json

        return parse_nftables_json(text, source_file=str(file_path), name=name or file_path.stem)

    if resolved_fmt == "terraform":
        from blastproof.parsers.terraform import parse_terraform_plan

        sg_inv: dict[str, list[str]] | None = None
        if inventory_path is not None:
            inv_data = json.loads(Path(inventory_path).read_text(encoding="utf-8"))
            if isinstance(inv_data, dict):
                sg_inv = inv_data.get("security_groups", inv_data)
        return parse_terraform_plan(
            text,
            source_file=str(file_path),
            name=name or file_path.stem,
            sg_inventory=sg_inv,
        )

    from blastproof.parsers.kubernetes import parse_kubernetes_yaml

    inv_text = Path(inventory_path).read_text(encoding="utf-8") if inventory_path is not None else None
    return parse_kubernetes_yaml(
        text,
        inventory_yaml=inv_text,
        source_file=str(file_path),
        name=name or file_path.stem,
    )
