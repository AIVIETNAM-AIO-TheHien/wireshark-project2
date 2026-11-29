"""Traceroute (UDP port 53 + ICMP echo) PDML analyzer with strict outer-vs-quoted separation."""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import SCHEMA_VERSION
from .tshark import PdmlPacket, PdmlProto, load_packets_from_input
from .utils import (
    ensure_dir,
    hex_to_bytes,
    make_evidence,
    safe_int,
    sha256_file,
    write_csv,
    write_json,
)

ICMP_TYPE_NAMES: dict[int, str] = {
    0: "Echo Reply",
    3: "Destination Unreachable",
    8: "Echo Request",
    11: "Time Exceeded",
}

ICMP_UNREACH_CODES: dict[int, str] = {
    0: "Network Unreachable",
    1: "Host Unreachable",
    2: "Protocol Unreachable",
    3: "Port Unreachable",
    4: "Fragmentation Needed",
    9: "Communication Administratively Prohibited (Net)",
    10: "Communication Administratively Prohibited (Host)",
    13: "Communication Administratively Prohibited",
}


def _is_sequential_traceroute_payload(payload: bytes) -> bool:
    """Detect common Linux/BSD traceroute sequential byte fills (e.g. `@ABC...` = 0x40, 0x41, 0x42...)."""
    if len(payload) < 8:
        return False
    run = 1
    max_run = 1
    for i in range(1, len(payload)):
        if payload[i] == (payload[i - 1] + 1) & 0xFF:
            run += 1
            if run > max_run:
                max_run = run
        else:
            run = 1
    return max_run >= 8


def _parse_dns_name_wire(buf: bytes, offset: int) -> int | None:
    """Walk an RFC 1035 domain name in `buf` starting at `offset`.

    Returns the next byte offset immediately after the name, or None if invalid/out-of-bounds.
    """
    length = len(buf)
    pos = offset
    visited_jumps: set[int] = set()
    jumped = False
    end_after_first_jump: int | None = None
    labels_seen = 0

    while True:
        if pos >= length:
            return None
        tag = buf[pos]
        if tag == 0:
            pos += 1
            return end_after_first_jump if jumped else pos
        if (tag & 0xC0) == 0xC0:
            if pos + 1 >= length:
                return None
            ptr = ((tag & 0x3F) << 8) | buf[pos + 1]
            if ptr >= length or ptr in visited_jumps:
                return None
            visited_jumps.add(ptr)
            if not jumped:
                end_after_first_jump = pos + 2
                jumped = True
            pos = ptr
        elif (tag & 0xC0) == 0:
            if tag > 63:
                return None
            pos += 1 + tag
            if pos > length:
                return None
            labels_seen += 1
            if labels_seen > 128:
                return None
        else:
            # Reserved label type bits (01 or 10) are invalid in standard DNS names
            return None


def validate_rfc1035_dns_payload(payload: bytes) -> dict[str, Any]:
    """Independently validate whether raw UDP payload bytes form a syntactically valid RFC 1035 DNS message."""
    reasons: list[str] = []
    ascii_seq = _is_sequential_traceroute_payload(payload)
    if ascii_seq:
        reasons.append("sequential_traceroute_fill_pattern_detected")

    if len(payload) < 12:
        reasons.append(f"payload_shorter_than_12_byte_dns_header (len={len(payload)})")
        return {
            "is_valid_rfc1035_dns": False,
            "sequential_traceroute_pattern": ascii_seq,
            "parsed_header": None,
            "reasons": reasons,
        }

    tx_id, flags, qdcount, ancount, nscount, arcount = struct.unpack("!HHHHHH", payload[:12])
    header = {
        "tx_id": f"0x{tx_id:04x}",
        "flags": f"0x{flags:04x}",
        "qdcount": qdcount,
        "ancount": ancount,
        "nscount": nscount,
        "arcount": arcount,
    }

    if qdcount == 0 and (ancount + nscount + arcount) == 0:
        reasons.append("empty_dns_section_counts")
        return {
            "is_valid_rfc1035_dns": False,
            "sequential_traceroute_pattern": ascii_seq,
            "parsed_header": header,
            "reasons": reasons,
        }

    if qdcount > 64 or (ancount + nscount + arcount) > 256:
        reasons.append(
            f"implausible_dns_section_counts (qd={qdcount}, an={ancount}, ns={nscount}, ar={arcount})"
        )
        return {
            "is_valid_rfc1035_dns": False,
            "sequential_traceroute_pattern": ascii_seq,
            "parsed_header": header,
            "reasons": reasons,
        }

    pos = 12
    for _ in range(qdcount):
        next_pos = _parse_dns_name_wire(payload, pos)
        if next_pos is None or next_pos + 4 > len(payload):
            reasons.append("question_section_invalid_or_truncated")
            return {
                "is_valid_rfc1035_dns": False,
                "sequential_traceroute_pattern": ascii_seq,
                "parsed_header": header,
                "reasons": reasons,
            }
        pos = next_pos + 4

    total_rrs = ancount + nscount + arcount
    for _ in range(total_rrs):
        next_pos = _parse_dns_name_wire(payload, pos)
        if next_pos is None or next_pos + 10 > len(payload):
            reasons.append("rr_header_invalid_or_truncated")
            return {
                "is_valid_rfc1035_dns": False,
                "sequential_traceroute_pattern": ascii_seq,
                "parsed_header": header,
                "reasons": reasons,
            }
        _, _, _, rdlength = struct.unpack("!HHIH", payload[next_pos : next_pos + 10])
        pos = next_pos + 10 + rdlength
        if pos > len(payload):
            reasons.append("rr_rdata_exceeds_payload_length")
            return {
                "is_valid_rfc1035_dns": False,
                "sequential_traceroute_pattern": ascii_seq,
                "parsed_header": header,
                "reasons": reasons,
            }

    if pos != len(payload):
        reasons.append(f"trailing_unparsed_bytes ({len(payload) - pos} bytes)")
        return {
            "is_valid_rfc1035_dns": False,
            "sequential_traceroute_pattern": ascii_seq,
            "parsed_header": header,
            "reasons": reasons,
        }

    if ascii_seq:
        return {
            "is_valid_rfc1035_dns": False,
            "sequential_traceroute_pattern": True,
            "parsed_header": header,
            "reasons": reasons,
        }

    return {
        "is_valid_rfc1035_dns": True,
        "sequential_traceroute_pattern": False,
        "parsed_header": header,
        "reasons": ["valid_rfc1035_header_questions_and_rr_bounds"],
    }


def _extract_udp_payload_bytes(pkt: PdmlPacket, udp_proto: PdmlProto) -> bytes:
    """Extract raw UDP payload bytes regardless of whether TShark dissected them as `data` or `dns`."""
    raw_hex = udp_proto.get_value("udp.payload") or udp_proto.get_show("udp.payload")
    if raw_hex:
        b = hex_to_bytes(raw_hex)
        if b:
            return b

    data_proto = pkt.get_outer_proto("data")
    if data_proto is not None:
        d_hex = data_proto.get_value("data.data") or data_proto.get_show("data.data")
        if d_hex:
            b = hex_to_bytes(d_hex)
            if b:
                return b

    dns_proto = pkt.get_outer_proto("dns")
    if dns_proto is not None:
        # Collect contiguous top-level field hex values if udp.payload wasn't emitted
        chunks: list[bytes] = []
        for fld in dns_proto.fields:
            if fld.value:
                chunks.append(hex_to_bytes(fld.value))
        joined = b"".join(chunks)
        if joined:
            return joined

    return b""


def _packet_has_malformed_flag(pkt: PdmlPacket) -> bool:
    if pkt.has_outer_proto("_ws.malformed"):
        return True
    for proto in pkt.outer_protos:
        for fld in proto.iter_fields(include_nested_protos=False):
            if fld.name in ("_ws.malformed", "_ws.expert") and "malformed" in (fld.showname + fld.show).lower():
                return True
    return False


@dataclass
class ProbeRecord:
    """Single outgoing UDP or ICMP traceroute probe."""

    mode: str  # "udp" or "icmp"
    frame_number: int
    time_epoch: float | None
    time_relative: float | None
    src_ip: str
    dst_ip: str
    ip_ttl: int
    ip_id: int | None
    # UDP fields
    udp_srcport: int | None = None
    udp_dstport: int | None = None
    udp_length: int | None = None
    udp_payload_len: int | None = None
    udp_payload_hex: str = ""
    udp_payload_ascii_preview: str = ""
    tshark_invoked_dns_dissector: bool = False
    tshark_malformed: bool = False
    dns_validation: dict[str, Any] = field(default_factory=dict)
    dns_classification: str = ""
    # ICMP fields
    icmp_type: int | None = None
    icmp_code: int | None = None
    icmp_ident: int | None = None
    icmp_seq: int | None = None
    icmp_payload_len: int | None = None
    # Matched reply
    matched_reply: dict[str, Any] | None = None


@dataclass
class ReplyRecord:
    """Outer ICMP reply (Time Exceeded, Destination Unreachable, or Echo Reply)."""

    frame_number: int
    time_epoch: float | None
    time_relative: float | None
    router_ip: str
    dst_ip: str
    outer_ip_ttl: int | None
    icmp_type: int
    icmp_code: int
    # For ICMP Echo Reply (type=0)
    icmp_ident: int | None = None
    icmp_seq: int | None = None
    # For ICMP Error (type=11 or 3): strictly extracted from pkt.quoted_protos
    quoted_ip_src: str = ""
    quoted_ip_dst: str = ""
    quoted_ip_proto: int | None = None
    quoted_ip_id: int | None = None
    quoted_ip_ttl: int | None = None
    quoted_udp_srcport: int | None = None
    quoted_udp_dstport: int | None = None
    quoted_udp_length: int | None = None
    quoted_icmp_type: int | None = None
    quoted_icmp_code: int | None = None
    quoted_icmp_ident: int | None = None
    quoted_icmp_seq: int | None = None
    has_quoted_dns_proto: bool = False


def _ascii_preview(payload: bytes, max_chars: int = 48) -> str:
    chars = [chr(b) if 32 <= b <= 126 else "." for b in payload[:max_chars]]
    return "".join(chars)


def _auto_detect_target_ip(
    candidate_udp: list[ProbeRecord],
    candidate_icmp: list[ProbeRecord],
    preferred_target: str | None = None,
) -> str:
    if preferred_target:
        return preferred_target

    # Score each destination IP by distinct low outgoing TTLs (1..30) across probes
    dst_ttls: dict[str, set[int]] = {}
    dst_counts: dict[str, int] = {}
    for probe in candidate_udp + candidate_icmp:
        if 1 <= probe.ip_ttl <= 64 and probe.dst_ip:
            dst_ttls.setdefault(probe.dst_ip, set()).add(probe.ip_ttl)
            dst_counts[probe.dst_ip] = dst_counts.get(probe.dst_ip, 0) + 1

    if not dst_ttls:
        return ""

    # Prefer destination with TTL=1 observed and highest count of distinct TTLs
    return max(
        dst_ttls.keys(),
        key=lambda ip: (
            1 if 1 in dst_ttls[ip] else 0,
            len(dst_ttls[ip]),
            dst_counts[ip],
            1 if ip == "8.8.8.8" else 0,
        ),
    )


def _extract_candidates_and_replies(
    packets: list[PdmlPacket],
) -> tuple[list[ProbeRecord], list[ProbeRecord], list[ReplyRecord], list[dict[str, Any]]]:
    udp_candidates: list[ProbeRecord] = []
    icmp_candidates: list[ProbeRecord] = []
    replies: list[ReplyRecord] = []
    quoted_isolation_log: list[dict[str, Any]] = []

    for pkt in packets:
        ip = pkt.get_outer_proto("ip")
        if ip is None:
            continue
        src_ip = ip.get_show("ip.src")
        dst_ip = ip.get_show("ip.dst")
        ip_ttl = ip.get_int("ip.ttl", base=10)
        ip_id = ip.get_int("ip.id", base=0)

        outer_icmp = pkt.get_outer_proto("icmp")
        outer_udp = pkt.get_outer_proto("udp")

        # Strict outer-vs-quoted discipline:
        # If outer protocol is ICMP, NEVER classify this packet as an outer UDP probe!
        if outer_icmp is not None:
            icmp_type = outer_icmp.get_int("icmp.type", base=10)
            icmp_code = outer_icmp.get_int("icmp.code", base=10) or 0
            if icmp_type is None:
                continue

            if icmp_type == 8:
                # Outgoing ICMP Echo Request probe
                icmp_ident = outer_icmp.get_int("icmp.ident", base=0)
                icmp_seq = outer_icmp.get_int("icmp.seq", base=0)
                data_proto = pkt.get_outer_proto("data")
                data_len = data_proto.get_int("data.len", base=10) if data_proto else None
                if data_len is None and data_proto is not None:
                    data_len = len(hex_to_bytes(data_proto.get_value("data.data")))
                icmp_candidates.append(
                    ProbeRecord(
                        mode="icmp",
                        frame_number=pkt.frame_number,
                        time_epoch=pkt.time_epoch,
                        time_relative=pkt.time_relative,
                        src_ip=src_ip,
                        dst_ip=dst_ip,
                        ip_ttl=ip_ttl if ip_ttl is not None else 0,
                        ip_id=ip_id,
                        icmp_type=icmp_type,
                        icmp_code=icmp_code,
                        icmp_ident=icmp_ident,
                        icmp_seq=icmp_seq,
                        icmp_payload_len=data_len,
                    )
                )
            elif icmp_type == 0:
                # ICMP Echo Reply (reached destination)
                replies.append(
                    ReplyRecord(
                        frame_number=pkt.frame_number,
                        time_epoch=pkt.time_epoch,
                        time_relative=pkt.time_relative,
                        router_ip=src_ip,
                        dst_ip=dst_ip,
                        outer_ip_ttl=ip_ttl,
                        icmp_type=icmp_type,
                        icmp_code=icmp_code,
                        icmp_ident=outer_icmp.get_int("icmp.ident", base=0),
                        icmp_seq=outer_icmp.get_int("icmp.seq", base=0),
                    )
                )
            elif icmp_type in (11, 3):
                # ICMP Error (Time Exceeded / Destination Unreachable) with quoted packet
                q_ip = pkt.get_quoted_proto("ip")
                q_udp = pkt.get_quoted_proto("udp")
                q_icmp = pkt.get_quoted_proto("icmp")
                has_q_dns = pkt.has_quoted_proto("dns")

                quoted_names = [p.name for p in pkt.quoted_protos]
                if quoted_names:
                    quoted_isolation_log.append(
                        {
                            "frame_number": pkt.frame_number,
                            "outer_protocol": "icmp",
                            "icmp_type": icmp_type,
                            "icmp_code": icmp_code,
                            "quoted_protocols": quoted_names,
                            "quoted_dns_isolated": has_q_dns,
                        }
                    )

                replies.append(
                    ReplyRecord(
                        frame_number=pkt.frame_number,
                        time_epoch=pkt.time_epoch,
                        time_relative=pkt.time_relative,
                        router_ip=src_ip,
                        dst_ip=dst_ip,
                        outer_ip_ttl=ip_ttl,
                        icmp_type=icmp_type,
                        icmp_code=icmp_code,
                        quoted_ip_src=q_ip.get_show("ip.src") if q_ip else "",
                        quoted_ip_dst=q_ip.get_show("ip.dst") if q_ip else "",
                        quoted_ip_proto=q_ip.get_int("ip.proto", base=10) if q_ip else None,
                        quoted_ip_id=q_ip.get_int("ip.id", base=0) if q_ip else None,
                        quoted_ip_ttl=q_ip.get_int("ip.ttl", base=10) if q_ip else None,
                        quoted_udp_srcport=q_udp.get_int("udp.srcport", base=10) if q_udp else None,
                        quoted_udp_dstport=q_udp.get_int("udp.dstport", base=10) if q_udp else None,
                        quoted_udp_length=q_udp.get_int("udp.length", base=10) if q_udp else None,
                        quoted_icmp_type=q_icmp.get_int("icmp.type", base=10) if q_icmp else None,
                        quoted_icmp_code=q_icmp.get_int("icmp.code", base=10) if q_icmp else None,
                        quoted_icmp_ident=q_icmp.get_int("icmp.ident", base=0) if q_icmp else None,
                        quoted_icmp_seq=q_icmp.get_int("icmp.seq", base=0) if q_icmp else None,
                        has_quoted_dns_proto=has_q_dns,
                    )
                )
            continue

        if outer_udp is not None:
            sport = outer_udp.get_int("udp.srcport", base=10)
            dport = outer_udp.get_int("udp.dstport", base=10)
            udp_len = outer_udp.get_int("udp.length", base=10)
            payload = _extract_udp_payload_bytes(pkt, outer_udp)
            payload_len = (
                max(0, udp_len - 8) if udp_len is not None else len(payload)
            )
            invoked_dns = pkt.has_outer_proto("dns")
            malformed = _packet_has_malformed_flag(pkt)
            validation = validate_rfc1035_dns_payload(payload)
            if malformed and "tshark_malformed_packet_flag" not in validation["reasons"]:
                validation["reasons"].append("tshark_malformed_packet_flag")
                validation["is_valid_rfc1035_dns"] = False

            if invoked_dns and not validation["is_valid_rfc1035_dns"]:
                classification = "traceroute_probe_misdissected_as_dns"
            elif invoked_dns and validation["is_valid_rfc1035_dns"]:
                classification = "valid_dns_message"
            elif validation["sequential_traceroute_pattern"]:
                classification = "traceroute_probe_non_dns_port"
            else:
                classification = "udp_probe_other"

            udp_candidates.append(
                ProbeRecord(
                    mode="udp",
                    frame_number=pkt.frame_number,
                    time_epoch=pkt.time_epoch,
                    time_relative=pkt.time_relative,
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    ip_ttl=ip_ttl if ip_ttl is not None else 0,
                    ip_id=ip_id,
                    udp_srcport=sport,
                    udp_dstport=dport,
                    udp_length=udp_len,
                    udp_payload_len=payload_len,
                    udp_payload_hex=payload.hex(),
                    udp_payload_ascii_preview=_ascii_preview(payload),
                    tshark_invoked_dns_dissector=invoked_dns,
                    tshark_malformed=malformed,
                    dns_validation=validation,
                    dns_classification=classification,
                )
            )

    return udp_candidates, icmp_candidates, replies, quoted_isolation_log


def _match_replies_to_probes(
    udp_probes: list[ProbeRecord],
    icmp_probes: list[ProbeRecord],
    replies: list[ReplyRecord],
) -> list[dict[str, Any]]:
    """Match ICMP error replies (via quoted IP/transport tuple) and Echo Replies to outgoing probes."""
    unmatched_replies: list[dict[str, Any]] = []

    for rep in replies:
        if rep.icmp_type == 0:
            # Echo Reply -> match closest preceding unmatched ICMP Echo Request
            match: ProbeRecord | None = None
            for probe in reversed(icmp_probes):
                if probe.frame_number >= rep.frame_number:
                    continue
                if probe.matched_reply is not None:
                    continue
                if (
                    probe.src_ip == rep.dst_ip
                    and probe.dst_ip == rep.router_ip
                    and probe.icmp_ident == rep.icmp_ident
                    and probe.icmp_seq == rep.icmp_seq
                ):
                    match = probe
                    break
            if match is not None:
                rtt_ms = (
                    round((rep.time_epoch - match.time_epoch) * 1000.0, 3)
                    if (rep.time_epoch is not None and match.time_epoch is not None)
                    else None
                )
                match.matched_reply = {
                    "reply_frame": rep.frame_number,
                    "reply_timestamp_epoch": rep.time_epoch,
                    "router_ip": rep.router_ip,
                    "outer_reply_ip_ttl": rep.outer_ip_ttl,
                    "icmp_type": rep.icmp_type,
                    "icmp_type_name": ICMP_TYPE_NAMES.get(rep.icmp_type, str(rep.icmp_type)),
                    "icmp_code": rep.icmp_code,
                    "icmp_code_name": "",
                    "quoted_ip_ttl": None,
                    "recovered_hop_ttl": match.ip_ttl,
                    "match_method": "icmp_echo_ident_seq",
                    "rtt_ms": rtt_ms,
                }
            else:
                unmatched_replies.append(
                    {
                        "reply_frame": rep.frame_number,
                        "router_ip": rep.router_ip,
                        "icmp_type": rep.icmp_type,
                        "icmp_code": rep.icmp_code,
                        "reason": "no_preceding_matching_icmp_echo_probe",
                    }
                )
            continue

        # ICMP Error (Time Exceeded=11 or Destination Unreachable=3)
        if rep.quoted_ip_proto == 17 or rep.quoted_udp_dstport is not None:
            # Match UDP probe via quoted (src_ip, dst_ip, udp_srcport, udp_dstport) + optional ip_id
            candidates: list[ProbeRecord] = []
            for probe in reversed(udp_probes):
                if probe.frame_number >= rep.frame_number:
                    continue
                if probe.matched_reply is not None:
                    continue
                if (
                    probe.src_ip == rep.quoted_ip_src
                    and probe.dst_ip == rep.quoted_ip_dst
                    and probe.udp_srcport == rep.quoted_udp_srcport
                    and probe.udp_dstport == rep.quoted_udp_dstport
                ):
                    candidates.append(probe)

            chosen: ProbeRecord | None = None
            match_method = "quoted_ip_udp_tuple"
            if candidates:
                if rep.quoted_ip_id is not None:
                    id_match = next((p for p in candidates if p.ip_id == rep.quoted_ip_id), None)
                    if id_match is not None:
                        chosen = id_match
                        match_method = "quoted_ip_udp_tuple_and_ip_id"
                if chosen is None:
                    chosen = candidates[0]

            if chosen is not None:
                rtt_ms = (
                    round((rep.time_epoch - chosen.time_epoch) * 1000.0, 3)
                    if (rep.time_epoch is not None and chosen.time_epoch is not None)
                    else None
                )
                chosen.matched_reply = {
                    "reply_frame": rep.frame_number,
                    "reply_timestamp_epoch": rep.time_epoch,
                    "router_ip": rep.router_ip,
                    "outer_reply_ip_ttl": rep.outer_ip_ttl,
                    "icmp_type": rep.icmp_type,
                    "icmp_type_name": ICMP_TYPE_NAMES.get(rep.icmp_type, str(rep.icmp_type)),
                    "icmp_code": rep.icmp_code,
                    "icmp_code_name": (
                        ICMP_UNREACH_CODES.get(rep.icmp_code, str(rep.icmp_code))
                        if rep.icmp_type == 3
                        else ("TTL Exceeded in Transit" if rep.icmp_type == 11 and rep.icmp_code == 0 else "")
                    ),
                    "quoted_ip_ttl": rep.quoted_ip_ttl,
                    "quoted_ip_id": rep.quoted_ip_id,
                    "recovered_hop_ttl": chosen.ip_ttl,
                    "match_method": match_method,
                    "rtt_ms": rtt_ms,
                }
            else:
                unmatched_replies.append(
                    {
                        "reply_frame": rep.frame_number,
                        "router_ip": rep.router_ip,
                        "icmp_type": rep.icmp_type,
                        "icmp_code": rep.icmp_code,
                        "quoted_tuple": f"{rep.quoted_ip_src}:{rep.quoted_udp_srcport}->{rep.quoted_ip_dst}:{rep.quoted_udp_dstport}",
                        "reason": "no_preceding_matching_udp_probe",
                    }
                )
        elif rep.quoted_ip_proto == 1 or rep.quoted_icmp_ident is not None:
            # Match ICMP Echo probe via quoted (src_ip, dst_ip, icmp_ident, icmp_seq) + optional ip_id
            candidates = []
            for probe in reversed(icmp_probes):
                if probe.frame_number >= rep.frame_number:
                    continue
                if probe.matched_reply is not None:
                    continue
                if (
                    probe.src_ip == rep.quoted_ip_src
                    and probe.dst_ip == rep.quoted_ip_dst
                    and probe.icmp_ident == rep.quoted_icmp_ident
                    and probe.icmp_seq == rep.quoted_icmp_seq
                ):
                    candidates.append(probe)

            chosen = None
            match_method = "quoted_ip_icmp_tuple"
            if candidates:
                if rep.quoted_ip_id is not None:
                    id_match = next((p for p in candidates if p.ip_id == rep.quoted_ip_id), None)
                    if id_match is not None:
                        chosen = id_match
                        match_method = "quoted_ip_icmp_tuple_and_ip_id"
                if chosen is None:
                    chosen = candidates[0]

            if chosen is not None:
                rtt_ms = (
                    round((rep.time_epoch - chosen.time_epoch) * 1000.0, 3)
                    if (rep.time_epoch is not None and chosen.time_epoch is not None)
                    else None
                )
                chosen.matched_reply = {
                    "reply_frame": rep.frame_number,
                    "reply_timestamp_epoch": rep.time_epoch,
                    "router_ip": rep.router_ip,
                    "outer_reply_ip_ttl": rep.outer_ip_ttl,
                    "icmp_type": rep.icmp_type,
                    "icmp_type_name": ICMP_TYPE_NAMES.get(rep.icmp_type, str(rep.icmp_type)),
                    "icmp_code": rep.icmp_code,
                    "icmp_code_name": (
                        "TTL Exceeded in Transit"
                        if rep.icmp_type == 11 and rep.icmp_code == 0
                        else ICMP_UNREACH_CODES.get(rep.icmp_code, "")
                    ),
                    "quoted_ip_ttl": rep.quoted_ip_ttl,
                    "quoted_ip_id": rep.quoted_ip_id,
                    "recovered_hop_ttl": chosen.ip_ttl,
                    "match_method": match_method,
                    "rtt_ms": rtt_ms,
                }
            else:
                unmatched_replies.append(
                    {
                        "reply_frame": rep.frame_number,
                        "router_ip": rep.router_ip,
                        "icmp_type": rep.icmp_type,
                        "icmp_code": rep.icmp_code,
                        "quoted_tuple": f"{rep.quoted_ip_src}->{rep.quoted_ip_dst} id={rep.quoted_icmp_ident} seq={rep.quoted_icmp_seq}",
                        "reason": "no_preceding_matching_icmp_probe",
                    }
                )
        else:
            unmatched_replies.append(
                {
                    "reply_frame": rep.frame_number,
                    "router_ip": rep.router_ip,
                    "icmp_type": rep.icmp_type,
                    "icmp_code": rep.icmp_code,
                    "reason": "unsupported_or_missing_quoted_transport",
                }
            )

    return unmatched_replies


def _serialize_probe(probe: ProbeRecord) -> dict[str, Any]:
    rep = probe.matched_reply
    return {
        "mode": probe.mode,
        "probe_frame": probe.frame_number,
        "probe_timestamp_epoch": probe.time_epoch,
        "src_ip": probe.src_ip,
        "dst_ip": probe.dst_ip,
        "ip_ttl": probe.ip_ttl,
        "ip_id": probe.ip_id,
        "udp_srcport": probe.udp_srcport,
        "udp_dstport": probe.udp_dstport,
        "udp_length": probe.udp_length,
        "udp_payload_len": probe.udp_payload_len,
        "udp_payload_hex": probe.udp_payload_hex or None,
        "udp_payload_ascii_preview": probe.udp_payload_ascii_preview or None,
        "tshark_invoked_dns_dissector": probe.tshark_invoked_dns_dissector,
        "tshark_malformed": probe.tshark_malformed,
        "is_valid_rfc1035_dns": probe.dns_validation.get("is_valid_rfc1035_dns") if probe.mode == "udp" else None,
        "dns_classification": probe.dns_classification or None,
        "dns_validation": probe.dns_validation if probe.mode == "udp" else None,
        "icmp_ident": probe.icmp_ident,
        "icmp_seq": probe.icmp_seq,
        "icmp_payload_len": probe.icmp_payload_len,
        "status": "reply" if rep is not None else "timeout",
        "reply_frame": rep["reply_frame"] if rep else None,
        "reply_timestamp_epoch": rep["reply_timestamp_epoch"] if rep else None,
        "router_ip": rep["router_ip"] if rep else None,
        "icmp_reply_type": rep["icmp_type"] if rep else None,
        "icmp_reply_type_name": rep["icmp_type_name"] if rep else None,
        "icmp_reply_code": rep["icmp_code"] if rep else None,
        "quoted_ip_ttl": rep["quoted_ip_ttl"] if rep else None,
        "recovered_hop_ttl": rep["recovered_hop_ttl"] if rep else probe.ip_ttl,
        "outer_reply_ip_ttl": rep["outer_reply_ip_ttl"] if rep else None,
        "match_method": rep["match_method"] if rep else None,
        "rtt_ms": rep["rtt_ms"] if rep else None,
    }


def _reply_reached_target(rep: dict[str, Any], target_ip: str) -> bool:
    return (
        (bool(target_ip) and rep["router_ip"] == target_ip)
        or rep["icmp_type"] == 0
        or (rep["icmp_type"] == 3 and rep["icmp_code"] == 3)
    )


def _group_hops(probes: list[ProbeRecord], mode: str, target_ip: str) -> list[dict[str, Any]]:
    by_ttl: dict[int, list[ProbeRecord]] = {}
    for p in probes:
        by_ttl.setdefault(p.ip_ttl, []).append(p)

    hops: list[dict[str, Any]] = []
    for ttl in sorted(by_ttl.keys()):
        group = by_ttl[ttl]
        routers: list[str] = []
        rtts: list[float] = []
        reply_frames: list[int] = []
        probe_frames = [p.frame_number for p in group]
        reply_count = 0
        timeout_count = 0
        reached_dest = False

        for p in group:
            rep = p.matched_reply
            if rep is not None:
                reply_count += 1
                reply_frames.append(rep["reply_frame"])
                rip = rep["router_ip"]
                if rip and rip not in routers:
                    routers.append(rip)
                if rep["rtt_ms"] is not None:
                    rtts.append(rep["rtt_ms"])
                if _reply_reached_target(rep, target_ip):
                    reached_dest = True
            else:
                timeout_count += 1

        hops.append(
            {
                "mode": mode,
                "hop_ttl": ttl,
                "probe_count": len(group),
                "reply_count": reply_count,
                "timeout_count": timeout_count,
                "all_timed_out": reply_count == 0,
                "probe_frames": probe_frames,
                "reply_frames": reply_frames,
                "responding_routers": routers,
                "multiple_routers": len(routers) > 1,
                "rtt_min_ms": round(min(rtts), 3) if rtts else None,
                "rtt_avg_ms": round(sum(rtts) / len(rtts), 3) if rtts else None,
                "rtt_max_ms": round(max(rtts), 3) if rtts else None,
                "reached_destination": reached_dest,
            }
        )
    return hops


def _build_mode_comparison(
    mode: str,
    target_ip: str,
    probes: list[ProbeRecord],
    hops: list[dict[str, Any]],
) -> dict[str, Any]:
    """Build capture-derived per-mode traceroute summary without discarding above-destination probes."""
    observed_probe_count = len(probes)
    max_observed_probe_ttl = max((p.ip_ttl for p in probes), default=None)
    first_destination_reply_probe_ttl = min(
        (
            p.ip_ttl
            for p in probes
            if p.matched_reply is not None and _reply_reached_target(p.matched_reply, target_ip)
        ),
        default=None,
    )

    limit_ttl = (
        first_destination_reply_probe_ttl
        if first_destination_reply_probe_ttl is not None
        else max_observed_probe_ttl
    )
    bounded_hops = [h for h in hops if limit_ttl is not None and h["hop_ttl"] <= limit_ttl]
    last_responding_hop = max(
        (h["hop_ttl"] for h in bounded_hops if h["reply_count"] > 0),
        default=None,
    )
    all_timeout_hops = [h["hop_ttl"] for h in bounded_hops if h["all_timed_out"]]
    all_timeout_hop_count = len(all_timeout_hops)
    responding_hop_count = sum(1 for h in bounded_hops if h["reply_count"] > 0)
    visible_hops_estimate = limit_ttl if limit_ttl is not None else 0

    if mode == "icmp" and any(
        p.matched_reply is not None and p.matched_reply["icmp_type"] == 0 for p in probes
    ):
        terminal_event = "icmp_echo_reply"
    elif mode == "udp" and any(
        p.matched_reply is not None
        and p.matched_reply["icmp_type"] == 3
        and p.matched_reply["icmp_code"] == 3
        for p in probes
    ):
        terminal_event = "icmp_port_unreachable"
    else:
        terminal_event = "no_terminal_response_captured"

    return {
        "mode": mode,
        "target_ip": target_ip,
        "observed_probe_count": observed_probe_count,
        "max_observed_probe_ttl": max_observed_probe_ttl,
        "first_destination_reply_probe_ttl": first_destination_reply_probe_ttl,
        "last_responding_hop": last_responding_hop,
        "all_timeout_hops": all_timeout_hops,
        "all_timeout_hop_count": all_timeout_hop_count,
        "responding_hop_count": responding_hop_count,
        "visible_hops_estimate": visible_hops_estimate,
        "terminal_event": terminal_event,
        "estimate_basis": "capture_derived",
        "timing_caveat": "Capture-derived from observed packets; traceroute console timing may differ.",
    }


def analyze_trace_packets(
    packets: list[PdmlPacket],
    input_path: str = "<memory>",
    input_sha256: str = "",
    target_ip: str | None = None,
) -> dict[str, Any]:
    """Run complete UDP + ICMP traceroute analysis on parsed PDML packets."""
    udp_candidates, icmp_candidates, replies, quoted_isolation_log = _extract_candidates_and_replies(packets)
    resolved_target = _auto_detect_target_ip(udp_candidates, icmp_candidates, preferred_target=target_ip)

    # Filter outgoing probes to the resolved trace destination; keep any real DNS traffic separate
    udp_probes: list[ProbeRecord] = []
    valid_dns_packets_to_target: list[dict[str, Any]] = []
    for p in udp_candidates:
        if resolved_target and p.dst_ip != resolved_target:
            continue
        # Separate genuine valid RFC 1035 DNS queries (usually normal OS TTL >= 32 and valid wire DNS)
        if p.dns_classification == "valid_dns_message":
            valid_dns_packets_to_target.append(_serialize_probe(p))
            continue
        udp_probes.append(p)

    icmp_probes = [
        p for p in icmp_candidates if (not resolved_target or p.dst_ip == resolved_target)
    ]

    unmatched_replies = _match_replies_to_probes(udp_probes, icmp_probes, replies)

    udp_hops = _group_hops(udp_probes, "udp", resolved_target)
    icmp_hops = _group_hops(icmp_probes, "icmp", resolved_target)
    comparison_rows = [
        _build_mode_comparison("udp", resolved_target, udp_probes, udp_hops),
        _build_mode_comparison("icmp", resolved_target, icmp_probes, icmp_hops),
    ]

    serialized_udp = [_serialize_probe(p) for p in udp_probes]
    serialized_icmp = [_serialize_probe(p) for p in icmp_probes]
    all_probes = sorted(serialized_udp + serialized_icmp, key=lambda x: x["probe_frame"])

    # DNS dissector vs valid DNS summary
    misdissected_dns_probes = [
        p for p in serialized_udp if p["dns_classification"] == "traceroute_probe_misdissected_as_dns"
    ]
    quoted_dns_artifacts = [
        item for item in quoted_isolation_log if item["quoted_dns_isolated"]
    ]
    dns_dissector_analysis = {
        "outer_udp_probes_dissected_as_dns_count": sum(
            1 for p in serialized_udp if p["tshark_invoked_dns_dissector"]
        ),
        "misdissected_traceroute_probes_count": len(misdissected_dns_probes),
        "misdissected_traceroute_probe_frames": [p["probe_frame"] for p in misdissected_dns_probes],
        "valid_dns_packets_to_target_count": len(valid_dns_packets_to_target),
        "valid_dns_packet_frames": [p["probe_frame"] for p in valid_dns_packets_to_target],
        "quoted_dns_dissector_artifacts_isolated_count": len(quoted_dns_artifacts),
        "quoted_dns_dissector_artifact_frames": [q["frame_number"] for q in quoted_dns_artifacts],
        "note": (
            "Wireshark/TShark automatically invokes the DNS dissector on UDP port 53 traffic. "
            "Traceroute probes sent to port 53 carry sequential fill bytes rather than RFC 1035 "
            "DNS headers/questions, so TShark dissector output on those probes is a port-based "
            "artifact, not valid DNS."
        ),
    }

    evidence: list[dict[str, Any]] = []
    if udp_probes:
        evidence.append(
            make_evidence(
                f"UDP traceroute probes to {resolved_target}",
                [p.frame_number for p in udp_probes],
                details=f"probes={len(udp_probes)}, hops={len(udp_hops)}",
            )
        )
    if icmp_probes:
        evidence.append(
            make_evidence(
                f"ICMP echo traceroute probes to {resolved_target}",
                [p.frame_number for p in icmp_probes],
                details=f"probes={len(icmp_probes)}, hops={len(icmp_hops)}",
            )
        )
    multi_router_hops = [h for h in (udp_hops + icmp_hops) if h["multiple_routers"]]
    if multi_router_hops:
        mr_frames = [f for h in multi_router_hops for f in h["reply_frames"]]
        evidence.append(
            make_evidence(
                "Hops with multiple responding routers (ECMP / path variance)",
                mr_frames,
                details="; ".join(
                    f"{h['mode']} ttl={h['hop_ttl']}:{h['responding_routers']}"
                    for h in multi_router_hops
                ),
            )
        )
    timeout_probes = [p for p in all_probes if p["status"] == "timeout"]
    if timeout_probes:
        evidence.append(
            make_evidence(
                "Traceroute probes with timeouts (no matching ICMP reply captured)",
                [p["probe_frame"] for p in timeout_probes],
                details=f"timeout_count={len(timeout_probes)}",
            )
        )
    if misdissected_dns_probes:
        evidence.append(
            make_evidence(
                "UDP port 53 traceroute probes misdissected by TShark DNS dissector (not valid RFC 1035 DNS)",
                [p["probe_frame"] for p in misdissected_dns_probes],
                details=f"count={len(misdissected_dns_probes)}",
            )
        )
    if quoted_isolation_log:
        evidence.append(
            make_evidence(
                "ICMP error packets with quoted IP/transport payloads isolated from outer protocols",
                [q["frame_number"] for q in quoted_isolation_log],
                details=f"count={len(quoted_isolation_log)}",
            )
        )

    return {
        "schema_version": SCHEMA_VERSION,
        "analyzer": "trace",
        "input_file": str(input_path),
        "input_sha256": input_sha256,
        "metrics": {
            "summary": {
                "target_ip": resolved_target,
                "udp_probe_count": len(udp_probes),
                "udp_reply_count": sum(1 for p in udp_probes if p.matched_reply is not None),
                "udp_timeout_count": sum(1 for p in udp_probes if p.matched_reply is None),
                "udp_hop_count": len(udp_hops),
                "icmp_probe_count": len(icmp_probes),
                "icmp_reply_count": sum(1 for p in icmp_probes if p.matched_reply is not None),
                "icmp_timeout_count": sum(1 for p in icmp_probes if p.matched_reply is None),
                "icmp_hop_count": len(icmp_hops),
                "multiple_router_hop_count": len(multi_router_hops),
                "unmatched_reply_count": len(unmatched_replies),
                "comparison": comparison_rows,
                "estimate_note": (
                    "Trace comparison metrics and RTT/hop estimates are capture-derived from "
                    "observed packets; traceroute console timing may differ."
                ),
            },
            "udp": {
                "hops": udp_hops,
                "probes": serialized_udp,
            },
            "icmp": {
                "hops": icmp_hops,
                "probes": serialized_icmp,
            },
            "dns_dissector_vs_valid_dns": dns_dissector_analysis,
            "quoted_protocol_isolation": quoted_isolation_log,
            "unmatched_replies": unmatched_replies,
        },
        "evidence": evidence,
    }


def write_trace_outputs(analysis: dict[str, Any], out_dir: Path) -> dict[str, Any]:
    """Write deterministic Traceroute JSON and CSV artifacts under `<out_dir>/trace/`."""
    trace_dir = ensure_dir(out_dir / "trace")
    metrics = analysis["metrics"]

    json_path = trace_dir / "trace_analysis.json"
    probes_csv = trace_dir / "trace_probes.csv"
    hops_csv = trace_dir / "trace_hops.csv"
    comparison_csv = trace_dir / "trace_comparison.csv"

    all_probes = sorted(
        metrics["udp"]["probes"] + metrics["icmp"]["probes"],
        key=lambda p: p["probe_frame"],
    )
    probe_count, probe_sha = write_csv(
        probes_csv,
        [
            "mode",
            "probe_frame",
            "probe_timestamp_epoch",
            "src_ip",
            "dst_ip",
            "ip_ttl",
            "ip_id",
            "udp_srcport",
            "udp_dstport",
            "udp_payload_len",
            "icmp_ident",
            "icmp_seq",
            "status",
            "reply_frame",
            "router_ip",
            "icmp_reply_type",
            "icmp_reply_code",
            "quoted_ip_ttl",
            "recovered_hop_ttl",
            "outer_reply_ip_ttl",
            "match_method",
            "rtt_ms",
            "tshark_invoked_dns_dissector",
            "is_valid_rfc1035_dns",
            "dns_classification",
        ],
        all_probes,
    )

    all_hops = metrics["udp"]["hops"] + metrics["icmp"]["hops"]
    hop_count, hop_sha = write_csv(
        hops_csv,
        [
            "mode",
            "hop_ttl",
            "probe_count",
            "reply_count",
            "timeout_count",
            "all_timed_out",
            "probe_frames",
            "reply_frames",
            "responding_routers",
            "multiple_routers",
            "rtt_min_ms",
            "rtt_avg_ms",
            "rtt_max_ms",
            "reached_destination",
        ],
        all_hops,
    )

    comp_count, comp_sha = write_csv(
        comparison_csv,
        [
            "mode",
            "target_ip",
            "observed_probe_count",
            "max_observed_probe_ttl",
            "first_destination_reply_probe_ttl",
            "last_responding_hop",
            "all_timeout_hops",
            "all_timeout_hop_count",
            "responding_hop_count",
            "visible_hops_estimate",
            "terminal_event",
            "estimate_basis",
            "timing_caveat",
        ],
        metrics["summary"]["comparison"],
    )

    json_sha = write_json(json_path, analysis)
    return {
        "analyzer": "trace",
        "artifacts": {
            "json": {"path": str(json_path), "sha256": json_sha},
            "probes_csv": {"path": str(probes_csv), "rows": probe_count, "sha256": probe_sha},
            "hops_csv": {"path": str(hops_csv), "rows": hop_count, "sha256": hop_sha},
            "comparison_csv": {"path": str(comparison_csv), "rows": comp_count, "sha256": comp_sha},
        },
    }


def analyze_trace_file(
    input_path: Path,
    out_dir: Path,
    tshark_bin: str = "tshark",
    target_ip: str | None = None,
) -> dict[str, Any]:
    """Load capture/PDML file via TShark PDML, run traceroute analysis, and write task-local outputs."""
    input_sha = sha256_file(input_path)
    packets = load_packets_from_input(input_path, tshark_bin=tshark_bin)
    analysis = analyze_trace_packets(
        packets,
        input_path=str(input_path),
        input_sha256=input_sha,
        target_ip=target_ip,
    )
    artifact_info = write_trace_outputs(analysis, out_dir)
    return {"analysis": analysis, **artifact_info}
