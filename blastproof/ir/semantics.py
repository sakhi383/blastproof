"""Protocol constants and vendor evaluation semantics helpers."""

from __future__ import annotations

from collections.abc import Sequence

from blastproof.ir.models import Direction

PROTO_ICMP = 1
PROTO_TCP = 6
PROTO_UDP = 17

ICMP_ECHO_REPLY = 0
ICMP_DEST_UNREACHABLE = 3
ICMP_FRAG_NEEDED_CODE = 4
ICMP_ECHO_REQUEST = 8

DEFAULT_EPHEMERAL_RANGE: tuple[int, int] = (1024, 65535)
AWS_EPHEMERAL_RANGE: tuple[int, int] = (32768, 65535)


def reverse_direction(direction: Direction) -> Direction:
    """Return the opposite flow direction for return-path evaluation."""
    return Direction.EGRESS if direction is Direction.INGRESS else Direction.INGRESS


def infer_k8s_policy_types(
    policy_types: Sequence[str] | None,
    *,
    has_egress_field: bool,
) -> tuple[Direction, ...]:
    """Infer exact Kubernetes NetworkPolicy policyTypes per upstream spec.

    Rules (kubernetes/api/networking/v1):
    - If ``policyTypes`` is explicitly set (non-empty), use those exact directions.
    - If ``policyTypes`` is omitted or empty:
      * ``Ingress`` is ALWAYS included.
      * ``Egress`` is included if and only if the manifest contains an ``egress`` key
        (even when its value is an empty list ``[]``).
    """
    if policy_types:
        result: list[Direction] = []
        for raw in policy_types:
            normalized = raw.strip().lower()
            if normalized == "ingress" and Direction.INGRESS not in result:
                result.append(Direction.INGRESS)
            elif normalized == "egress" and Direction.EGRESS not in result:
                result.append(Direction.EGRESS)
        if result:
            return tuple(result)

    inferred = [Direction.INGRESS]
    if has_egress_field:
        inferred.append(Direction.EGRESS)
    return tuple(inferred)
