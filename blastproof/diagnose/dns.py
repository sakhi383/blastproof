"""Wire-level DNS debugger: timeouts, NXDOMAIN/SERVFAIL, and split-horizon discrepancies."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field

from scapy.layers.dns import DNS, DNSQR

from blastproof.diagnose.models import DiagnosisCategory, DiagnosisFinding, Severity, TimelineEvent

_PRIVATE_NETS = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("127.0.0.0/8"),
    ipaddress.IPv4Network("169.254.0.0/16"),
    ipaddress.IPv4Network("100.64.0.0/10"),
)


def _ip_scope(ip: str) -> str:
    try:
        addr = ipaddress.IPv4Address(ip)
    except ValueError:
        return "other"
    if any(addr in net for net in _PRIVATE_NETS):
        return "private"
    return "public"


@dataclass
class DnsAnalyzer:
    """Tracks DNS queries, responses, RCODEs, and per-resolver answer scopes."""

    pending_queries: dict[tuple[str, str, int, int], tuple[float, str]] = field(default_factory=dict)
    errors: list[tuple[float, str, str, int, str]] = field(default_factory=list)
    # qname -> resolver_ip -> set of answered IPv4 strings
    answers_by_qname: dict[str, dict[str, set[str]]] = field(default_factory=dict)
    first_answer_ts: dict[str, float] = field(default_factory=dict)

    def observe(
        self,
        *,
        ts: float,
        src_ip: str,
        dst_ip: str,
        src_port: int,
        dst_port: int,
        payload: bytes,
    ) -> None:
        if not payload:
            return
        try:
            dns = DNS(payload)
        except Exception:
            return

        txid = int(dns.id)
        qname = ""
        if dns.haslayer(DNSQR) and dns[DNSQR].qname:
            raw_q = dns[DNSQR].qname
            qname = (raw_q.decode("ascii", errors="replace") if isinstance(raw_q, bytes) else str(raw_q)).rstrip(".")

        if int(dns.qr) == 0:
            # Query
            self.pending_queries[(src_ip, dst_ip, src_port, txid)] = (ts, qname)
            return

        # Response: match and pop pending query
        self.pending_queries.pop((dst_ip, src_ip, dst_port, txid), None)
        rcode = int(dns.rcode)
        if rcode in (2, 3):
            self.errors.append((ts, src_ip, dst_ip, rcode, qname))
            return

        # Collect IPv4 A records (handles Scapy 2.8 PacketListField & older linked lists)
        an_count = int(dns.ancount or 0)
        if an_count > 0:
            an_list = dns.getfieldval("an") or []
            if isinstance(an_list, list):
                for rr in an_list:
                    if int(getattr(rr, "type", 0)) == 1:
                        rdata = getattr(rr, "rdata", None)
                        if rdata is not None:
                            self.answers_by_qname.setdefault(qname, {}).setdefault(src_ip, set()).add(str(rdata))
                            self.first_answer_ts.setdefault(qname, ts)
            else:
                cur: object | None = an_list
                for _ in range(an_count):
                    if cur is None:
                        break
                    if int(getattr(cur, "type", 0)) == 1:
                        rdata = getattr(cur, "rdata", None)
                        if rdata is not None:
                            self.answers_by_qname.setdefault(qname, {}).setdefault(src_ip, set()).add(str(rdata))
                            self.first_answer_ts.setdefault(qname, ts)
                    payload_obj = getattr(cur, "payload", None)
                    cur = payload_obj if getattr(payload_obj, "name", "") == "DNS Resource Record" else None

    def finalize(self) -> tuple[list[DiagnosisFinding], list[TimelineEvent]]:
        findings: list[DiagnosisFinding] = []
        events: list[TimelineEvent] = []

        # 1. Unanswered queries -> DNS timeout
        for (client_ip, resolver_ip, _sport, txid), (ts, qname) in self.pending_queries.items():
            findings.append(
                DiagnosisFinding(
                    category=DiagnosisCategory.DNS_TIMEOUT,
                    severity=Severity.HIGH,
                    title=f"DNS timeout for {qname or 'unknown'}",
                    detail=f"DNS query txn={txid} for '{qname}' from {client_ip} -> {resolver_ip} received no response",
                    evidence={"qname": qname, "txid": txid, "client_ip": client_ip, "resolver_ip": resolver_ip},
                    timestamp=ts,
                )
            )
            events.append(
                TimelineEvent(
                    timestamp=ts,
                    src=client_ip,
                    dst=resolver_ip,
                    protocol="DNS",
                    summary=f"Query timeout: {qname} (txid={txid})",
                    category=DiagnosisCategory.DNS_TIMEOUT.value,
                )
            )

        # 2. NXDOMAIN / SERVFAIL
        for ts, resolver_ip, client_ip, rcode, qname in self.errors:
            cat = DiagnosisCategory.DNS_NXDOMAIN if rcode == 3 else DiagnosisCategory.DNS_SERVFAIL
            label = "NXDOMAIN" if rcode == 3 else "SERVFAIL"
            findings.append(
                DiagnosisFinding(
                    category=cat,
                    severity=Severity.MEDIUM if rcode == 3 else Severity.HIGH,
                    title=f"DNS {label} for {qname or 'unknown'}",
                    detail=f"Resolver {resolver_ip} returned {label} (rcode={rcode}) for '{qname}' to {client_ip}",
                    evidence={"qname": qname, "rcode": rcode, "resolver_ip": resolver_ip, "client_ip": client_ip},
                    timestamp=ts,
                )
            )
            events.append(
                TimelineEvent(
                    timestamp=ts,
                    src=resolver_ip,
                    dst=client_ip,
                    protocol="DNS",
                    summary=f"{label}: {qname}",
                    category=cat.value,
                )
            )

        # 3. Split-horizon discrepancies (conflicting scopes across distinct resolvers)
        for qname, by_resolver in self.answers_by_qname.items():
            if len(by_resolver) < 2:
                continue
            scopes_by_resolver = {
                res_ip: sorted({_ip_scope(ip) for ip in ips})
                for res_ip, ips in by_resolver.items()
            }
            unique_scopes = {sc for slist in scopes_by_resolver.values() for sc in slist}
            if len(unique_scopes) >= 2:
                ts = self.first_answer_ts.get(qname, 0.0)
                findings.append(
                    DiagnosisFinding(
                        category=DiagnosisCategory.DNS_SPLIT_HORIZON,
                        severity=Severity.MEDIUM,
                        title=f"DNS split-horizon discrepancy for {qname}",
                        detail=(
                            f"'{qname}' resolved to conflicting IP scopes across resolvers: "
                            + ", ".join(f"{r}={sorted(ips)}" for r, ips in by_resolver.items())
                        ),
                        evidence={
                            "qname": qname,
                            "resolvers": {r: sorted(ips) for r, ips in by_resolver.items()},
                            "scopes": scopes_by_resolver,
                        },
                        timestamp=ts,
                    )
                )
                events.append(
                    TimelineEvent(
                        timestamp=ts,
                        src=",".join(sorted(by_resolver)),
                        dst="multiple",
                        protocol="DNS",
                        summary=f"Split-horizon mismatch for {qname}",
                        category=DiagnosisCategory.DNS_SPLIT_HORIZON.value,
                    )
                )

        return findings, events
