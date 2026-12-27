"""FastAPI route handlers wired directly to BlastProof's real Z3 engine."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pydantic
import z3
from fastapi import APIRouter, File, Form, HTTPException, UploadFile

from blastproof import __version__
from blastproof.ai import resolve_provider, run_copilot_fix
from blastproof.api.scenarios import (
    DIAGNOSE_DIR,
    get_scenario,
    list_diagnose_pcaps,
    list_scenarios,
)
from blastproof.api.schemas import (
    ApiAuditResponse,
    ApiDiffResponse,
    AuditRuleMeta,
    GraphEdge,
    GraphNode,
    HealthResponse,
    ReachabilityGraphData,
    ScenarioInfo,
    ScenariosResponse,
)
from blastproof.api.security import resolve_under_base, save_upload_temp
from blastproof.diagnose import diagnose_pcap
from blastproof.engine import (
    EngineConfig,
    InvariantReport,
    InvariantSet,
    audit_policy_set,
    check_asymmetry,
    diff_policy_sets,
    load_invariants_yaml,
    verify_invariants,
)
from blastproof.ir.models import Direction, NormalizedRule, PolicySet
from blastproof.parsers import parse_file
from blastproof.reports import render_diff_markdown
from blastproof.telemetry import (
    CorrelationReport,
    FlowRecord,
    correlate_policy_change,
    parse_pcap_flows,
    parse_vpc_flow_log,
    parse_zeek_conn_log,
)
from blastproof.telemetry.models import RISK_PRECEDENCE

router = APIRouter()


def _rule_summary(rule: NormalizedRule) -> str:
    src = "any" if rule.src_ip.match_any else f"{'!' if rule.src_ip.negated else ''}{','.join(str(i) for i in rule.src_ip.intervals[:2])}"
    dst = "any" if rule.dst_ip.match_any else f"{'!' if rule.dst_ip.negated else ''}{','.join(str(i) for i in rule.dst_ip.intervals[:2])}"
    if rule.protocol.value == "icmp":
        dport = f"icmp:{rule.icmp_type if rule.icmp_type is not None else '*'}"
    else:
        dport = "any" if rule.dst_port.match_any else f"{'!' if rule.dst_port.negated else ''}{','.join(str(p) for p in rule.dst_port.ranges[:2])}"
    return f"{rule.protocol.value.upper()} {src} -> {dst}:{dport}"


def _filter_invariants(inv_set: InvariantSet, pset: PolicySet) -> InvariantSet:
    gids = {g.id for g in pset.groups}
    pids = {p.id for p in pset.paths}
    matched = tuple(
        i
        for i in inv_set.invariants
        if (i.target_group_id in gids if i.target_group_id else i.target_path_id in pids)
    )
    return inv_set.model_copy(update={"invariants": matched})


def _load_flows(traffic_path: Path | None) -> tuple[FlowRecord, ...]:
    if traffic_path is None:
        return ()
    suffix = traffic_path.suffix.lower()
    if suffix in (".pcap", ".pcapng"):
        return parse_pcap_flows(traffic_path).flows
    first = traffic_path.read_text(encoding="utf-8", errors="replace").splitlines()[:1]
    if first and (first[0].startswith("#") or first[0].startswith("{")):
        return parse_zeek_conn_log(traffic_path).flows
    return parse_vpc_flow_log(traffic_path).flows


def _build_reachability_graph(
    before: PolicySet,
    after: PolicySet,
    diffs: list[Any],
    inv_report: InvariantReport | None,
    correlations: list[CorrelationReport],
) -> ReachabilityGraphData:
    nodes: list[GraphNode] = []
    edges: list[GraphEdge] = []
    seen_nodes: set[str] = set()

    def _ensure_node(node_id: str, label: str, kind: str, *, mode: str | None = None, rule_count: int = 0, risk: str = "neutral") -> None:
        if node_id in seen_nodes:
            return
        seen_nodes.add(node_id)
        nodes.append(GraphNode(id=node_id, label=label, kind=kind, mode=mode, rule_count=rule_count, risk=risk))

    corr_by_group = {c.scope: c.overall_classification.value for c in correlations}
    violated_targets: set[str] = set()
    if inv_report is not None:
        for r in inv_report.results:
            if not r.passed:
                violated_targets.add(r.target.split(":", 1)[-1])

    all_groups = {g.id: g for g in before.groups}
    for g in after.groups:
        all_groups[g.id] = g

    for gid, g in sorted(all_groups.items()):
        risk = corr_by_group.get(gid, "neutral")
        if gid in violated_targets:
            risk = "VIOLATION"
        _ensure_node(
            f"group:{gid}",
            gid,
            "group",
            mode=g.evaluation_mode.value,
            rule_count=len(g.rules),
            risk=risk,
        )

    edge_idx = 0
    for d in diffs:
        tgt_node = f"group:{d.scope}"
        for w in d.newly_allowed[:8]:
            src_node = f"ip:{w.src_ip}"
            _ensure_node(src_node, w.src_ip, "source", risk="EXPANDS_EXPOSURE")
            edge_idx += 1
            edges.append(
                GraphEdge(
                    id=f"e-{edge_idx}",
                    source=src_node,
                    target=tgt_node,
                    label=f"+{w.protocol.upper()}:{w.dst_port if w.dst_port is not None else 'icmp'}",
                    status="newly_allowed",
                    witness=w.format_short(),
                )
            )
        for w in d.newly_blocked[:8]:
            src_node = f"ip:{w.src_ip}"
            _ensure_node(src_node, w.src_ip, "source", risk="BLOCKS_ACTIVE_TRAFFIC")
            edge_idx += 1
            edges.append(
                GraphEdge(
                    id=f"e-{edge_idx}",
                    source=src_node,
                    target=tgt_node,
                    label=f"-{w.protocol.upper()}:{w.dst_port if w.dst_port is not None else 'icmp'}",
                    status="newly_blocked",
                    witness=w.format_short(),
                )
            )

    if inv_report is not None:
        for inv in inv_report.results:
            if not inv.passed and inv.violation_witness is not None:
                w = inv.violation_witness
                src_node = f"ip:{w.src_ip}"
                _ensure_node(src_node, w.src_ip, "source", risk="VIOLATION")
                target_id = inv.target.split(":", 1)[-1]
                tgt_node = f"group:{target_id}"
                if tgt_node not in seen_nodes:
                    _ensure_node(tgt_node, target_id, "group", risk="VIOLATION")
                edge_idx += 1
                edges.append(
                    GraphEdge(
                        id=f"e-{edge_idx}",
                        source=src_node,
                        target=tgt_node,
                        label=f"FAIL {inv.invariant_id}",
                        status="violation",
                        witness=w.format_short(),
                    )
                )

    return ReachabilityGraphData(nodes=nodes, edges=edges)


@router.get("/health", response_model=HealthResponse)
@router.get("/api/health", response_model=HealthResponse)
def health() -> HealthResponse:
    return HealthResponse(
        version=__version__,
        z3_version=z3.get_version_string(),
        pydantic_version=pydantic.__version__,
        scenario_count=len(list_scenarios()),
        diagnose_pcap_count=len(list_diagnose_pcaps()),
    )


@router.get("/api/scenarios", response_model=ScenariosResponse)
def scenarios() -> ScenariosResponse:
    items = [
        ScenarioInfo(
            id=s.id,
            name=s.name,
            format=s.format,
            description=s.description,
            has_inventory=s.inventory_path is not None and s.inventory_path.is_file(),
            has_invariants=s.invariants_path is not None and s.invariants_path.is_file(),
            has_traffic=s.traffic_path is not None and s.traffic_path.is_file(),
        )
        for s in list_scenarios()
    ]
    return ScenariosResponse(
        scenarios=items,
        diagnose_pcaps=list_diagnose_pcaps(),
        has_trusted_ca=(DIAGNOSE_DIR / "trusted_ca.pem").is_file(),
    )


@router.post("/api/audit", response_model=ApiAuditResponse)
async def api_audit(
    scenario_id: str | None = Form(default=None),
    policy: UploadFile | None = File(default=None),
    inventory: UploadFile | None = File(default=None),
    timeout_ms: int = Form(default=5000),
) -> ApiAuditResponse:
    try:
        async with save_upload_temp(policy) as pol_tmp, save_upload_temp(inventory) as inv_tmp:
            if pol_tmp is not None:
                pset = parse_file(pol_tmp, inventory_path=inv_tmp)
                source_name = policy.filename if policy and policy.filename else "upload"
                resolved_id = None
            elif scenario_id:
                sc = get_scenario(scenario_id)
                pset = parse_file(sc.before_path, inventory_path=sc.inventory_path)
                source_name = sc.before_path.name
                resolved_id = sc.id
            else:
                raise HTTPException(status_code=400, detail="Provide either scenario_id or policy file")

            cfg = EngineConfig(timeout_ms=max(100, min(timeout_ms, 60_000)))
            audits = audit_policy_set(pset, config=cfg)
            asyms = [check_asymmetry(g, config=cfg) for g in pset.groups]
    except HTTPException:
        raise
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    rule_meta: dict[str, dict[str, AuditRuleMeta]] = {}
    for g in pset.groups:
        rule_meta[g.id] = {
            r.id: AuditRuleMeta(
                id=r.id,
                priority=r.priority,
                action=r.action.value,
                direction=r.direction.value,
                protocol=r.protocol.value,
                summary=_rule_summary(r),
                source_ref=f"{Path(r.source_ref.file).name}:{r.source_ref.line or r.source_ref.rule_id or ''}",
            )
            for r in g.rules
        }

    return ApiAuditResponse(
        scenario_id=resolved_id,
        source_name=source_name,
        audits=[a.model_dump(mode="json") for a in audits],
        asymmetries=[x.model_dump(mode="json") for x in asyms],
        rule_meta=rule_meta,
        warnings=list(pset.warnings),
        summary={
            "groups": len(audits),
            "shadowed": sum(len(a.shadowed_rules) for a in audits),
            "partially_shadowed": sum(len(a.partially_shadowed_rules) for a in audits),
            "redundant": sum(len(a.redundant_rules) for a in audits),
            "unshadow_traps": sum(len(a.unshadow_traps) for a in audits),
            "asymmetry_findings": sum(len(x.findings) for x in asyms),
        },
    )


@router.post("/api/diff", response_model=ApiDiffResponse)
async def api_diff(
    scenario_id: str | None = Form(default=None),
    before: UploadFile | None = File(default=None),
    after: UploadFile | None = File(default=None),
    inventory: UploadFile | None = File(default=None),
    invariants: UploadFile | None = File(default=None),
    traffic: UploadFile | None = File(default=None),
    timeout_ms: int = Form(default=5000),
) -> ApiDiffResponse:
    try:
        async with (
            save_upload_temp(before) as b_tmp,
            save_upload_temp(after) as a_tmp,
            save_upload_temp(inventory) as inv_tmp,
            save_upload_temp(invariants) as invs_tmp,
            save_upload_temp(traffic) as tr_tmp,
        ):
            if b_tmp is not None and a_tmp is not None:
                b_set = parse_file(b_tmp, inventory_path=inv_tmp)
                a_set = parse_file(a_tmp, inventory_path=inv_tmp)
                before_name = before.filename if before and before.filename else "before"
                after_name = after.filename if after and after.filename else "after"
                invs_path = invs_tmp
                traffic_path = tr_tmp
                resolved_id = None
            elif scenario_id:
                sc = get_scenario(scenario_id)
                b_set = parse_file(sc.before_path, inventory_path=sc.inventory_path)
                a_set = parse_file(sc.after_path, inventory_path=sc.inventory_path)
                before_name = f"{sc.before_path.parent.name}/{sc.before_path.name}"
                after_name = f"{sc.after_path.parent.name}/{sc.after_path.name}"
                invs_path = invs_tmp or sc.invariants_path
                traffic_path = tr_tmp or sc.traffic_path
                resolved_id = sc.id
            else:
                raise HTTPException(status_code=400, detail="Provide scenario_id or both before and after files")

            cfg = EngineConfig(timeout_ms=max(100, min(timeout_ms, 60_000)))
            diffs = diff_policy_sets(b_set, a_set, config=cfg)

            inv_report: InvariantReport | None = None
            if invs_path is not None:
                inv_all = load_invariants_yaml(invs_path)
                inv_report = verify_invariants(a_set, _filter_invariants(inv_all, a_set), config=cfg)

            flows = _load_flows(traffic_path)
            correlations = correlate_policy_change(b_set, a_set, flows, config=cfg) if flows else []
    except HTTPException:
        raise
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    graph = _build_reachability_graph(b_set, a_set, diffs, inv_report, correlations)
    highest_risk = (
        min(
            (c.overall_classification for c in correlations),
            key=lambda x: RISK_PRECEDENCE[x],
        ).value
        if correlations
        else None
    )

    return ApiDiffResponse(
        scenario_id=resolved_id,
        before_name=before_name,
        after_name=after_name,
        diffs=[d.model_dump(mode="json") for d in diffs],
        invariants=inv_report.model_dump(mode="json") if inv_report else None,
        correlations=[c.model_dump(mode="json") for c in correlations],
        graph=graph,
        markdown=render_diff_markdown(diffs, invariants=inv_report, correlations=correlations),
        warnings=[*b_set.warnings, *a_set.warnings],
        summary={
            "groups_diffed": len(diffs),
            "newly_allowed_classes": sum(len(d.newly_allowed) for d in diffs),
            "newly_blocked_classes": sum(len(d.newly_blocked) for d in diffs),
            "invariants_passed": inv_report.all_passed if inv_report else None,
            "highest_risk": highest_risk,
        },
    )


@router.post("/api/diagnose")
async def api_diagnose(
    pcap_name: str | None = Form(default=None),
    pcap: UploadFile | None = File(default=None),
    policy: UploadFile | None = File(default=None),
    inventory: UploadFile | None = File(default=None),
    trusted_ca: UploadFile | None = File(default=None),
    group_id: str | None = Form(default=None),
    direction: str = Form(default="ingress"),
    use_demo_ca: bool = Form(default=False),
) -> dict[str, Any]:
    try:
        async with (
            save_upload_temp(pcap) as pcap_tmp,
            save_upload_temp(policy) as pol_tmp,
            save_upload_temp(inventory) as inv_tmp,
            save_upload_temp(trusted_ca) as ca_tmp,
        ):
            if pcap_tmp is not None:
                target_pcap = pcap_tmp
            elif pcap_name:
                target_pcap = resolve_under_base(DIAGNOSE_DIR, pcap_name, label="pcap_name")
            else:
                raise HTTPException(status_code=400, detail="Provide either pcap_name or uploaded pcap file")

            pset = parse_file(pol_tmp, inventory_path=inv_tmp) if pol_tmp is not None else None
            ca_path: Path | None = ca_tmp
            if ca_path is None and use_demo_ca:
                demo_ca = DIAGNOSE_DIR / "trusted_ca.pem"
                if demo_ca.is_file():
                    ca_path = demo_ca

            flow_dir = Direction.EGRESS if direction.lower() == "egress" else Direction.INGRESS
            report = diagnose_pcap(
                target_pcap,
                policy_set=pset,
                policy_group_id=group_id,
                direction=flow_dir,
                trusted_ca_path=ca_path,
            )
            payload = report.model_dump(mode="json")
            if pcap_name:
                payload["pcap_path"] = pcap_name
            elif pcap and pcap.filename:
                payload["pcap_path"] = Path(pcap.filename.replace("\\", "/")).name
            return payload
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/api/fix")
async def api_fix(
    scenario_id: str | None = Form(default=None),
    before: UploadFile | None = File(default=None),
    after: UploadFile | None = File(default=None),
    invariants: UploadFile | None = File(default=None),
    inventory: UploadFile | None = File(default=None),
    provider: str = Form(default="auto"),
    no_ai: bool = Form(default=True),
    max_retries: int = Form(default=2),
) -> dict[str, Any]:
    try:
        async with (
            save_upload_temp(before) as b_tmp,
            save_upload_temp(after) as a_tmp,
            save_upload_temp(invariants) as invs_tmp,
            save_upload_temp(inventory) as inv_tmp,
        ):
            if b_tmp is not None and a_tmp is not None and invs_tmp is not None:
                b_set = parse_file(b_tmp, inventory_path=inv_tmp)
                a_set = parse_file(a_tmp, inventory_path=inv_tmp)
                invs_path = invs_tmp
                before_ref = before.filename if before and before.filename else "before"
            elif scenario_id:
                sc = get_scenario(scenario_id)
                if sc.invariants_path is None or not sc.invariants_path.is_file():
                    raise HTTPException(status_code=400, detail=f"Scenario '{scenario_id}' has no invariants file")
                b_set = parse_file(sc.before_path, inventory_path=sc.inventory_path)
                a_set = parse_file(sc.after_path, inventory_path=sc.inventory_path)
                invs_path = invs_tmp or sc.invariants_path
                try:
                    before_ref = sc.before_path.relative_to(DIAGNOSE_DIR.parent.parent).as_posix()
                except ValueError:
                    before_ref = f"{sc.before_path.parent.name}/{sc.before_path.name}"
            else:
                raise HTTPException(status_code=400, detail="Provide scenario_id or before/after/invariants files")

            inv_scoped = _filter_invariants(load_invariants_yaml(invs_path), a_set)
            ai_provider = resolve_provider(provider, no_ai=no_ai)
            result = run_copilot_fix(
                b_set,
                a_set,
                inv_scoped,
                ai_provider,
                max_retries=max(0, min(max_retries, 2)),
                before_ref=before_ref,
            )
            return result.model_dump(mode="json")
    except HTTPException:
        raise
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
