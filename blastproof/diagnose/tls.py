"""Wire-level TLS debugger: SNI RST, Alert decoding, TLS 1.2 cert validation, TLS 1.3 notice."""

from __future__ import annotations

import datetime
import struct
from dataclasses import dataclass, field
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.hazmat.primitives.asymmetric.padding import PKCS1v15

from blastproof.diagnose.models import DiagnosisCategory, DiagnosisFinding, Severity, TimelineEvent

_TLS_ALERT_NAMES: dict[int, str] = {
    0: "close_notify",
    10: "unexpected_message",
    20: "bad_record_mac",
    40: "handshake_failure",
    42: "bad_certificate",
    43: "unsupported_certificate",
    44: "certificate_revoked",
    45: "certificate_expired",
    46: "certificate_unknown",
    47: "illegal_parameter",
    48: "unknown_ca",
    49: "access_denied",
    50: "decode_error",
    51: "decrypt_error",
    70: "protocol_version",
    71: "insufficient_security",
    80: "internal_error",
    109: "missing_extension",
    112: "unrecognized_name",
    116: "certificate_required",
    120: "no_application_protocol",
}


def _parse_sni_extension(ext_data: bytes) -> str | None:
    if len(ext_data) < 2:
        return None
    list_len = struct.unpack("!H", ext_data[:2])[0]
    pos = 2
    end = min(len(ext_data), 2 + list_len)
    while pos + 3 <= end:
        name_type = ext_data[pos]
        name_len = struct.unpack("!H", ext_data[pos + 1 : pos + 3])[0]
        pos += 3
        if name_type == 0 and pos + name_len <= end:
            return ext_data[pos : pos + name_len].decode("ascii", errors="replace")
        pos += name_len
    return None


def _parse_supported_versions_server(ext_data: bytes) -> int | None:
    if len(ext_data) == 2:
        return int(struct.unpack("!H", ext_data)[0])
    return None


def _parse_supported_versions_client(ext_data: bytes) -> list[int]:
    if len(ext_data) < 1:
        return []
    vlen = ext_data[0]
    versions: list[int] = []
    pos = 1
    end = min(len(ext_data), 1 + vlen)
    while pos + 2 <= end:
        versions.append(int(struct.unpack("!H", ext_data[pos : pos + 2])[0]))
        pos += 2
    return versions


def _parse_client_hello(body: bytes) -> tuple[str | None, bool]:
    """Return (sni, offers_tls13)."""
    if len(body) < 34:
        return None, False
    pos = 34  # legacy_version (2) + random (32)
    if pos >= len(body):
        return None, False
    sid_len = body[pos]
    pos += 1 + sid_len
    if pos + 2 > len(body):
        return None, False
    cs_len = struct.unpack("!H", body[pos : pos + 2])[0]
    pos += 2 + cs_len
    if pos >= len(body):
        return None, False
    comp_len = body[pos]
    pos += 1 + comp_len
    if pos + 2 > len(body):
        return None, False
    ext_len = struct.unpack("!H", body[pos : pos + 2])[0]
    pos += 2
    ext_end = min(len(body), pos + ext_len)

    sni: str | None = None
    offers_tls13 = False
    while pos + 4 <= ext_end:
        etype, elen = struct.unpack("!HH", body[pos : pos + 4])
        pos += 4
        edata = body[pos : pos + elen]
        pos += elen
        if etype == 0x0000:
            sni = _parse_sni_extension(edata)
        elif etype == 0x002B and 0x0304 in _parse_supported_versions_client(edata):
            offers_tls13 = True
    return sni, offers_tls13


def _parse_server_hello_is_tls13(body: bytes) -> bool:
    if len(body) < 34:
        return False
    pos = 34
    if pos >= len(body):
        return False
    sid_len = body[pos]
    pos += 1 + sid_len + 3  # cipher_suite (2) + compression (1)
    if pos + 2 > len(body):
        return False
    ext_len = struct.unpack("!H", body[pos : pos + 2])[0]
    pos += 2
    ext_end = min(len(body), pos + ext_len)
    while pos + 4 <= ext_end:
        etype, elen = struct.unpack("!HH", body[pos : pos + 4])
        pos += 4
        edata = body[pos : pos + elen]
        pos += elen
        if etype == 0x002B and _parse_supported_versions_server(edata) == 0x0304:
            return True
    return False


def _parse_tls12_certificates(body: bytes) -> list[bytes]:
    if len(body) < 3:
        return []
    total_len = int.from_bytes(body[:3], "big")
    pos = 3
    end = min(len(body), 3 + total_len)
    certs: list[bytes] = []
    while pos + 3 <= end:
        clen = int.from_bytes(body[pos : pos + 3], "big")
        pos += 3
        if pos + clen <= end:
            certs.append(body[pos : pos + clen])
        pos += clen
    return certs


def _verify_cert_signed_by(cert: x509.Certificate, issuer: x509.Certificate) -> bool:
    pub = issuer.public_key()
    try:
        if isinstance(pub, rsa.RSAPublicKey):
            assert cert.signature_hash_algorithm is not None
            pub.verify(cert.signature, cert.tbs_certificate_bytes, PKCS1v15(), cert.signature_hash_algorithm)
            return True
        if isinstance(pub, ec.EllipticCurvePublicKey):
            assert cert.signature_hash_algorithm is not None
            pub.verify(cert.signature, cert.tbs_certificate_bytes, ec.ECDSA(cert.signature_hash_algorithm))
            return True
        if isinstance(pub, ed25519.Ed25519PublicKey):
            pub.verify(cert.signature, cert.tbs_certificate_bytes)
            return True
    except Exception:
        return False
    return False


def _load_trusted_cas(trusted_ca_path: str | Path | None) -> list[x509.Certificate]:
    if trusted_ca_path is None:
        return []
    pem = Path(trusted_ca_path).read_bytes()
    return x509.load_pem_x509_certificates(pem)


@dataclass
class _TlsFlowState:
    client_hello_ts: float | None = None
    sni: str | None = None
    offers_tls13: bool = False
    server_hello_seen: bool = False
    is_tls13: bool = False
    rst_after_ch_ts: float | None = None
    alerts: list[tuple[float, str, str, int, str]] = field(default_factory=list)
    certs: list[tuple[float, str, str, list[bytes]]] = field(default_factory=list)
    tls13_ts: float | None = None
    client_ip: str = ""
    server_ip: str = ""
    client_port: int = 0
    server_port: int = 0


@dataclass
class TlsAnalyzer:
    """Inspects TLS handshakes, SNI resets, alerts, and TLS 1.2 certificate chains."""

    trusted_ca_path: str | Path | None = None
    flows: dict[tuple[str, str, int, int], _TlsFlowState] = field(default_factory=dict)

    def _canonical_key(self, src_ip: str, dst_ip: str, sport: int, dport: int) -> tuple[str, str, int, int]:
        a = (src_ip, dst_ip, sport, dport)
        b = (dst_ip, src_ip, dport, sport)
        if a in self.flows:
            return a
        if b in self.flows:
            return b
        return a

    def observe_tcp(
        self,
        *,
        ts: float,
        src_ip: str,
        dst_ip: str,
        src_port: int,
        dst_port: int,
        flags: int,
        payload: bytes,
    ) -> None:
        key = self._canonical_key(src_ip, dst_ip, src_port, dst_port)

        if flags & 0x04:  # RST
            st = self.flows.get(key)
            if (
                st is not None
                and st.client_hello_ts is not None
                and not st.server_hello_seen
                and st.rst_after_ch_ts is None
            ):
                st.rst_after_ch_ts = ts
            return

        if len(payload) < 5:
            return

        # Walk concatenated TLS records inside TCP payload.
        pos = 0
        while pos + 5 <= len(payload):
            ctype = payload[pos]
            # Record version check (0x0300..0x0304)
            major = payload[pos + 1]
            rlen = struct.unpack("!H", payload[pos + 3 : pos + 5])[0]
            if major != 3 or ctype not in (0x15, 0x16) or pos + 5 + rlen > len(payload):
                break
            rec = payload[pos + 5 : pos + 5 + rlen]
            pos += 5 + rlen

            if ctype == 0x15 and len(rec) >= 2:  # Alert
                level = "fatal" if rec[0] == 2 else ("warning" if rec[0] == 1 else f"level-{rec[0]}")
                code = rec[1]
                desc = _TLS_ALERT_NAMES.get(code, f"alert_{code}")
                st = self.flows.setdefault(
                    key,
                    _TlsFlowState(client_ip=dst_ip, server_ip=src_ip, client_port=dst_port, server_port=src_port),
                )
                st.alerts.append((ts, src_ip, dst_ip, code, f"{level}:{desc}"))
            elif ctype == 0x16 and len(rec) >= 4:  # Handshake
                hpos = 0
                while hpos + 4 <= len(rec):
                    htype = rec[hpos]
                    hlen = int.from_bytes(rec[hpos + 1 : hpos + 4], "big")
                    hbody = rec[hpos + 4 : hpos + 4 + hlen]
                    hpos += 4 + hlen

                    if htype == 0x01:  # ClientHello
                        sni, offers_13 = _parse_client_hello(hbody)
                        st = self.flows.setdefault(
                            key,
                            _TlsFlowState(client_ip=src_ip, server_ip=dst_ip, client_port=src_port, server_port=dst_port),
                        )
                        st.client_hello_ts = ts
                        st.sni = sni
                        st.offers_tls13 = offers_13
                        st.client_ip = src_ip
                        st.server_ip = dst_ip
                        st.client_port = src_port
                        st.server_port = dst_port
                    elif htype == 0x02:  # ServerHello
                        st = self.flows.setdefault(
                            key,
                            _TlsFlowState(client_ip=dst_ip, server_ip=src_ip, client_port=dst_port, server_port=src_port),
                        )
                        st.server_hello_seen = True
                        if _parse_server_hello_is_tls13(hbody):
                            st.is_tls13 = True
                            st.tls13_ts = ts
                    elif htype == 0x0B:  # Certificate (cleartext in TLS 1.2)
                        certs = _parse_tls12_certificates(hbody)
                        if certs:
                            st = self.flows.setdefault(
                                key,
                                _TlsFlowState(client_ip=dst_ip, server_ip=src_ip, client_port=dst_port, server_port=src_port),
                            )
                            st.certs.append((ts, src_ip, dst_ip, certs))

    def finalize(self) -> tuple[list[DiagnosisFinding], list[TimelineEvent]]:
        findings: list[DiagnosisFinding] = []
        events: list[TimelineEvent] = []
        trusted_cas = _load_trusted_cas(self.trusted_ca_path)

        for st in self.flows.values():
            # 1. Immediate RST after ClientHello -> possible SNI reset
            if st.rst_after_ch_ts is not None and st.client_hello_ts is not None:
                delta_ms = round((st.rst_after_ch_ts - st.client_hello_ts) * 1000.0, 2)
                findings.append(
                    DiagnosisFinding(
                        category=DiagnosisCategory.TLS_SNI_RESET,
                        severity=Severity.HIGH,
                        title="Possible TLS SNI reset",
                        detail=(
                            f"TCP RST received {delta_ms} ms after TLS ClientHello "
                            f"(SNI={st.sni or 'none'}) for {st.client_ip}:{st.client_port} -> "
                            f"{st.server_ip}:{st.server_port}"
                        ),
                        evidence={
                            "sni": st.sni,
                            "delta_ms": delta_ms,
                            "client_ip": st.client_ip,
                            "server_ip": st.server_ip,
                            "server_port": st.server_port,
                        },
                        timestamp=st.rst_after_ch_ts,
                    )
                )
                events.append(
                    TimelineEvent(
                        timestamp=st.rst_after_ch_ts,
                        src=st.server_ip,
                        dst=st.client_ip,
                        protocol="TLS",
                        summary=f"RST after ClientHello (SNI={st.sni or 'none'})",
                        category=DiagnosisCategory.TLS_SNI_RESET.value,
                    )
                )

            # 2. TLS Alerts (0x15)
            for ts, src, dst, code, label in st.alerts:
                sev = Severity.HIGH if label.startswith("fatal") else Severity.MEDIUM
                findings.append(
                    DiagnosisFinding(
                        category=DiagnosisCategory.TLS_ALERT,
                        severity=sev,
                        title=f"TLS Alert: {label} ({code})",
                        detail=f"TLS Alert record {label} (code {code}) from {src} -> {dst} (SNI={st.sni or 'none'})",
                        evidence={"code": code, "label": label, "sni": st.sni, "src_ip": src, "dst_ip": dst},
                        timestamp=ts,
                    )
                )
                events.append(
                    TimelineEvent(
                        timestamp=ts,
                        src=src,
                        dst=dst,
                        protocol="TLS",
                        summary=f"TLS Alert {label} ({code})",
                        category=DiagnosisCategory.TLS_ALERT.value,
                    )
                )

            # 3. TLS 1.2 Certificate validation (self-signed or untrusted against --trusted-ca)
            for ts, src, dst, raw_certs in st.certs:
                try:
                    leaf = x509.load_der_x509_certificate(raw_certs[0])
                except Exception:
                    continue
                issuer_str = leaf.issuer.rfc4514_string()
                subject_str = leaf.subject.rfc4514_string()
                reasons: list[str] = []

                is_self_signed = leaf.issuer == leaf.subject
                if is_self_signed:
                    reasons.append("self_signed")

                now = datetime.datetime.now(datetime.UTC)
                if leaf.not_valid_after_utc < now:
                    reasons.append("expired")

                if trusted_cas:
                    signed_by_ca = any(_verify_cert_signed_by(leaf, ca) for ca in trusted_cas)
                    if not signed_by_ca:
                        reasons.append("untrusted_issuer")

                if reasons:
                    findings.append(
                        DiagnosisFinding(
                            category=DiagnosisCategory.TLS_CERT_UNTRUSTED,
                            severity=Severity.CRITICAL if "untrusted_issuer" in reasons or is_self_signed else Severity.HIGH,
                            title=f"Suspicious TLS certificate ({', '.join(reasons)})",
                            detail=(
                                f"TLS 1.2 certificate from {src} -> {dst} (SNI={st.sni or 'none'}) "
                                f"flagged: {', '.join(reasons)}. Subject='{subject_str}', Issuer='{issuer_str}'."
                            ),
                            evidence={
                                "reasons": reasons,
                                "subject": subject_str,
                                "issuer": issuer_str,
                                "sni": st.sni,
                                "trusted_ca_checked": bool(trusted_cas),
                                "src_ip": src,
                                "dst_ip": dst,
                            },
                            timestamp=ts,
                        )
                    )
                    events.append(
                        TimelineEvent(
                            timestamp=ts,
                            src=src,
                            dst=dst,
                            protocol="TLS",
                            summary=f"TLS 1.2 cert flagged ({', '.join(reasons)}): {issuer_str}",
                            category=DiagnosisCategory.TLS_CERT_UNTRUSTED.value,
                        )
                    )

            # 4. Honest notice when TLS 1.3 encrypts the Certificate message
            if st.is_tls13 and not st.certs:
                findings.append(
                    DiagnosisFinding(
                        category=DiagnosisCategory.TLS_13_ENCRYPTED_CERT,
                        severity=Severity.INFO,
                        title="TLS 1.3 Certificate message is encrypted",
                        detail=(
                            f"Negotiated TLS 1.3 (SNI={st.sni or 'none'}) between "
                            f"{st.client_ip} and {st.server_ip}; the Certificate message is "
                            f"encrypted on the wire and cannot be verified passively."
                        ),
                        evidence={"sni": st.sni, "client_ip": st.client_ip, "server_ip": st.server_ip},
                        timestamp=st.tls13_ts,
                    )
                )

        return findings, events
