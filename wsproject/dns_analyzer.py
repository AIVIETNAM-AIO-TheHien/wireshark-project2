"""DNS over UDP/TCP PDML analyzer: 3-exchange comparison, wire encoding, RRs, TC->TCP retry, observations/unknowns."""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import SCHEMA_VERSION
from .tshark import PdmlField, PdmlPacket, PdmlProto, load_packets_from_input
from .utils import (
    ensure_dir,
    hex_to_bytes,
    make_evidence,
    safe_int,
    sha256_file,
    write_csv,
    write_json,
)

DNS_TYPE_NAMES: dict[int, str] = {
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    12: "PTR",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    33: "SRV",
    41: "OPT",
    43: "DS",
    46: "RRSIG",
    47: "NSEC",
    48: "DNSKEY",
    50: "NSEC3",
    255: "ANY",
}

DNS_CLASS_NAMES: dict[int, str] = {
    1: "IN",
    3: "CH",
    4: "HS",
    255: "ANY",
}

DNS_RCODE_NAMES: dict[int, str] = {
    0: "NOERROR",
    1: "FORMERR",
    2: "SERVFAIL",
    3: "NXDOMAIN",
    4: "NOTIMP",
    5: "REFUSED",
}

# Standard public IPv4 root server addresses (for corroborating root peer identity alongside observed A lookups)
KNOWN_ROOT_SERVER_IPV4: frozenset[str] = frozenset(
    {
        "198.41.0.4",     # a.root-servers.net
        "170.247.170.2",  # b.root-servers.net
        "199.9.14.201",   # b.root-servers.net (legacy)
        "192.33.4.12",    # c.root-servers.net
        "199.7.91.13",    # d.root-servers.net
        "192.203.230.10", # e.root-servers.net
        "192.5.5.241",    # f.root-servers.net
        "192.112.36.4",   # g.root-servers.net
        "198.97.190.53",  # h.root-servers.net
        "192.36.148.17",  # i.root-servers.net
        "192.58.128.30",  # j.root-servers.net
        "193.0.14.129",   # k.root-servers.net
        "199.7.83.42",    # l.root-servers.net
        "202.12.27.33",   # m.root-servers.net
    }
)


def encode_dns_qname_wire(qname: str) -> tuple[bytes, list[dict[str, Any]]]:
    """Encode a domain name into RFC 1035 wire label format.

    Returns (wire_bytes, labels_breakdown).
    Example: 'tuoitre.vn' -> b'\\x07tuoitre\\x02vn\\x00'.
    Root '.' or '' -> b'\\x00'.
    """
    cleaned = qname.strip()
    if cleaned in ("", ".", "<Root>"):
        return b"\x00", [{"length": 0, "label": "", "hex": "00"}]

    labels_raw = [lbl for lbl in cleaned.rstrip(".").split(".") if lbl]
    out = bytearray()
    breakdown: list[dict[str, Any]] = []
    for label in labels_raw:
        encoded = label.encode("ascii", errors="replace")
        length = len(encoded)
        out.append(length)
        out.extend(encoded)
        breakdown.append(
            {
                "length": length,
                "label": label,
                "hex": f"{length:02x}" + encoded.hex(),
            }
        )
    out.append(0)
    breakdown.append({"length": 0, "label": "", "hex": "00"})
    return bytes(out), breakdown


def build_question_wire_encoding(
    qname: str,
    qtype: int,
    qclass: int,
    observed_qname_hex: str = "",
    observed_question_hex: str = "",
) -> dict[str, Any]:
    """Build detailed RFC 1035 question wire encoding and compare with PDML observed hex."""
    qname_wire, labels = encode_dns_qname_wire(qname)
    tail_wire = struct.pack("!HH", qtype & 0xFFFF, qclass & 0xFFFF)
    full_wire = qname_wire + tail_wire

    obs_qname = "".join(observed_qname_hex.replace(":", "").split()).lower()
    obs_full = "".join(observed_question_hex.replace(":", "").split()).lower()

    wire_matches: bool | None = None
    if obs_full:
        wire_matches = obs_full == full_wire.hex()
    elif obs_qname:
        wire_matches = obs_qname == qname_wire.hex()

    return {
        "qname": qname,
        "qtype": qtype,
        "qtype_name": DNS_TYPE_NAMES.get(qtype, str(qtype)),
        "qclass": qclass,
        "qclass_name": DNS_CLASS_NAMES.get(qclass, str(qclass)),
        "labels": labels,
        "rfc1035_qname_hex": qname_wire.hex(),
        "rfc1035_question_hex": full_wire.hex(),
        "rfc1035_question_bytes": len(full_wire),
        "observed_qname_hex": obs_qname or None,
        "observed_question_hex": obs_full or None,
        "wire_matches_rfc1035": wire_matches,
    }


@dataclass
class DnsMessageRecord:
    """Parsed outer DNS message from a single PDML packet."""

    frame_number: int
    time_epoch: float | None
    time_relative: float | None
    frame_len: int | None
    ip_version: int
    ip_hdr_len: int
    transport: str  # "udp" or "tcp"
    transport_hdr_len: int
    transport_payload_len: int
    tcp_stream: int | None
    tcp_length_prefix: int | None
    dns_message_len: int
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    client_ip: str
    client_port: int
    server_ip: str
    server_port: int
    tx_id: int | None
    tx_id_hex: str | None
    is_response: bool
    flags: dict[str, Any]
    counts: dict[str, int]
    questions: list[dict[str, Any]] = field(default_factory=list)
    rrs: list[dict[str, Any]] = field(default_factory=list)
    edns0_present: bool = False
    edns0_udp_payload_size: int | None = None
    udp_length: int | None = None


def _normalize_qname(raw: str) -> str:
    cleaned = raw.strip()
    if cleaned in ("", ".", "<Root>"):
        return "."
    return cleaned.rstrip(".")


def _parse_dns_flags(dns_proto: PdmlProto) -> tuple[bool, dict[str, Any]]:
    raw_flags_int = dns_proto.get_int("dns.flags", base=0)
    raw_flags_hex = f"0x{raw_flags_int:04x}" if raw_flags_int is not None else None

    def _flag_bit(name: str, shift: int, mask: int) -> int:
        val = dns_proto.get_int(name, base=0)
        if val is not None:
            return val
        if raw_flags_int is not None:
            return (raw_flags_int >> shift) & mask
        return 0

    qr = _flag_bit("dns.flags.response", 15, 0x1)
    opcode = _flag_bit("dns.flags.opcode", 11, 0xF)
    aa = _flag_bit("dns.flags.authoritative", 10, 0x1)
    tc = _flag_bit("dns.flags.truncated", 9, 0x1)
    rd = _flag_bit("dns.flags.recdesired", 8, 0x1)
    ra = _flag_bit("dns.flags.recavail", 7, 0x1)
    z = _flag_bit("dns.flags.z", 6, 0x1)
    ad = _flag_bit("dns.flags.authenticated", 5, 0x1)
    cd = _flag_bit("dns.flags.checkdisable", 4, 0x1)
    rcode = _flag_bit("dns.flags.rcode", 0, 0xF)

    flags = {
        "raw_hex": raw_flags_hex,
        "qr": qr,
        "opcode": opcode,
        "aa": aa,
        "tc": tc,
        "rd": rd,
        "ra": ra,
        "z": z,
        "ad": ad,
        "cd": cd,
        "rcode": rcode,
        "rcode_name": DNS_RCODE_NAMES.get(rcode, str(rcode)),
    }
    return bool(qr), flags


def _extract_questions(dns_proto: PdmlProto) -> list[dict[str, Any]]:
    questions: list[dict[str, Any]] = []

    def _parse_question_container(container: PdmlField) -> dict[str, Any] | None:
        qname_fld = next((f for f in container.iter_fields() if f.name == "dns.qry.name"), None)
        if qname_fld is None:
            return None
        qtype_fld = next((f for f in container.iter_fields() if f.name == "dns.qry.type"), None)
        qclass_fld = next((f for f in container.iter_fields() if f.name == "dns.qry.class"), None)
        qname = _normalize_qname(qname_fld.show)
        qtype = safe_int(qtype_fld.show, base=0) if qtype_fld else 1
        qclass = safe_int(qclass_fld.show, base=0) if qclass_fld else 1
        return build_question_wire_encoding(
            qname=qname,
            qtype=qtype if qtype is not None else 1,
            qclass=qclass if qclass is not None else 1,
            observed_qname_hex=qname_fld.value,
            observed_question_hex=container.value,
        )

    # Standard Wireshark PDML groups questions under a "Queries" wrapper field
    for fld in dns_proto.fields:
        if fld.show.lower() == "queries" or fld.showname.lower().startswith("queries"):
            for child in fld.children:
                parsed = _parse_question_container(child)
                if parsed is not None:
                    questions.append(parsed)

    # Fallback: flat dns.qry.name fields directly under <proto name="dns">
    if not questions:
        qnames = dns_proto.find_fields("dns.qry.name")
        qtypes = dns_proto.find_fields("dns.qry.type")
        qclasses = dns_proto.find_fields("dns.qry.class")
        for idx, qn in enumerate(qnames):
            qt = safe_int(qtypes[idx].show, base=0) if idx < len(qtypes) else 1
            qc = safe_int(qclasses[idx].show, base=0) if idx < len(qclasses) else 1
            questions.append(
                build_question_wire_encoding(
                    qname=_normalize_qname(qn.show),
                    qtype=qt if qt is not None else 1,
                    qclass=qc if qc is not None else 1,
                    observed_qname_hex=qn.value,
                )
            )
    return questions


def _extract_rr_rdata(rr_node: PdmlField, rr_type: int | None) -> tuple[str, int | None]:
    """Extract primary human-readable RDATA value and optional EDNS0 UDP payload size."""
    edns_size: int | None = None
    if rr_type == 41:
        # OPT pseudo-RR
        for f in rr_node.iter_fields():
            if f.name == "dns.rr.udp_payload_size":
                edns_size = safe_int(f.show, base=0)
        return (f"OPT(udp_payload_size={edns_size})" if edns_size is not None else "OPT"), edns_size

    preferred_fields = (
        "dns.a",
        "dns.aaaa",
        "dns.ns",
        "dns.cname",
        "dns.ptr.domain_name",
        "dns.mx.mail_exchange",
        "dns.txt",
        "dns.soa.mname",
        "dns.srv.target",
    )
    for fname in preferred_fields:
        fld = next((f for f in rr_node.iter_fields() if f.name == fname), None)
        if fld is not None and fld.show:
            return fld.show, None

    # Fallback to RR node's summary showname/show if specific rdata field not listed
    if rr_node.show:
        return rr_node.show, None
    return "", None


def _extract_rrs(dns_proto: PdmlProto, frame_number: int) -> tuple[list[dict[str, Any]], bool, int | None]:
    rrs: list[dict[str, Any]] = []
    edns0_present = False
    edns0_udp_size: int | None = None

    section_map = {
        "answers": "answer",
        "authoritative nameservers": "authority",
        "additional records": "additional",
    }

    for fld in dns_proto.fields:
        section = section_map.get(fld.show.strip().lower())
        if section is None:
            lower_sn = fld.showname.strip().lower()
            for k, v in section_map.items():
                if lower_sn.startswith(k):
                    section = v
                    break
        if section is None:
            continue

        for rr_node in fld.children:
            name_fld = next((f for f in rr_node.iter_fields() if f.name == "dns.resp.name"), None)
            type_fld = next((f for f in rr_node.iter_fields() if f.name == "dns.resp.type"), None)
            class_fld = next((f for f in rr_node.iter_fields() if f.name == "dns.resp.class"), None)
            ttl_fld = next((f for f in rr_node.iter_fields() if f.name == "dns.resp.ttl"), None)
            len_fld = next((f for f in rr_node.iter_fields() if f.name == "dns.resp.len"), None)

            if name_fld is None and type_fld is None:
                continue

            rr_type = safe_int(type_fld.show, base=0) if type_fld else None
            rr_class = safe_int(class_fld.show, base=0) if class_fld else None
            ttl = safe_int(ttl_fld.show, base=10) if ttl_fld else None
            rdlength = safe_int(len_fld.show, base=10) if len_fld else None
            rdata, opt_udp = _extract_rr_rdata(rr_node, rr_type)

            if rr_type == 41:
                edns0_present = True
                if opt_udp is not None:
                    edns0_udp_size = opt_udp

            rrs.append(
                {
                    "frame_number": frame_number,
                    "section": section,
                    "name": _normalize_qname(name_fld.show) if name_fld else ".",
                    "type_code": rr_type,
                    "type_name": DNS_TYPE_NAMES.get(rr_type, str(rr_type)) if rr_type is not None else "",
                    "class_code": rr_class,
                    "class_name": DNS_CLASS_NAMES.get(rr_class, f"0x{rr_class:04x}") if rr_class is not None else "",
                    "ttl": ttl,
                    "rdlength": rdlength,
                    "rdata": rdata,
                    "raw_hex": rr_node.value or None,
                }
            )

    return rrs, edns0_present, edns0_udp_size


def _extract_outer_dns_messages(packets: list[PdmlPacket]) -> list[DnsMessageRecord]:
    """Extract only OUTER DNS messages (strictly ignoring quoted DNS inside ICMP errors)."""
    messages: list[DnsMessageRecord] = []

    for pkt in packets:
        # Never treat ICMP error packets as outer DNS even if they quote a UDP/53 probe
        if pkt.has_outer_proto("icmp") or pkt.has_outer_proto("icmpv6"):
            continue
        dns_proto = pkt.get_outer_proto("dns")
        if dns_proto is None:
            continue

        ip_proto = pkt.get_outer_proto("ip")
        ipv6_proto = pkt.get_outer_proto("ipv6")
        if ip_proto is not None:
            ip_version = 4
            src_ip = ip_proto.get_show("ip.src")
            dst_ip = ip_proto.get_show("ip.dst")
            ip_hdr_len = ip_proto.get_int("ip.hdr_len", base=10) or 20
        elif ipv6_proto is not None:
            ip_version = 6
            src_ip = ipv6_proto.get_show("ipv6.src")
            dst_ip = ipv6_proto.get_show("ipv6.dst")
            ip_hdr_len = 40
        else:
            ip_version = 0
            src_ip, dst_ip, ip_hdr_len = "", "", 0

        udp_proto = pkt.get_outer_proto("udp")
        tcp_proto = pkt.get_outer_proto("tcp")

        if udp_proto is not None:
            transport = "udp"
            src_port = udp_proto.get_int("udp.srcport", base=10) or 0
            dst_port = udp_proto.get_int("udp.dstport", base=10) or 0
            udp_len = udp_proto.get_int("udp.length", base=10)
            transport_hdr_len = 8
            transport_payload_len = max(0, udp_len - 8) if udp_len is not None else (dns_proto.size or 0)
            tcp_stream = None
            tcp_length_prefix = None
            dns_message_len = transport_payload_len
            udp_length = udp_len if udp_len is not None else (transport_hdr_len + dns_message_len)
        elif tcp_proto is not None:
            transport = "tcp"
            src_port = tcp_proto.get_int("tcp.srcport", base=10) or 0
            dst_port = tcp_proto.get_int("tcp.dstport", base=10) or 0
            transport_hdr_len = tcp_proto.get_int("tcp.hdr_len", base=10) or 20
            transport_payload_len = tcp_proto.get_int("tcp.len", base=10) or (dns_proto.size or 0)
            tcp_stream = tcp_proto.get_int("tcp.stream", base=10)
            if tcp_stream is None:
                tcp_stream = 0
            tcp_length_prefix = dns_proto.get_int("dns.length", base=10)
            if tcp_length_prefix is None:
                # Try parsing first 2 bytes of tcp.payload
                payload_bytes = hex_to_bytes(tcp_proto.get_value("tcp.payload"))
                if len(payload_bytes) >= 2:
                    tcp_length_prefix = struct.unpack("!H", payload_bytes[:2])[0]
            dns_message_len = (
                tcp_length_prefix
                if tcp_length_prefix is not None
                else max(0, transport_payload_len - 2)
            )
            udp_length = None
        else:
            continue

        is_response, flags = _parse_dns_flags(dns_proto)
        tx_id = dns_proto.get_int("dns.id", base=0)
        tx_id_hex = f"0x{tx_id:04x}" if tx_id is not None else None

        if is_response:
            server_ip, server_port = src_ip, src_port
            client_ip, client_port = dst_ip, dst_port
        else:
            client_ip, client_port = src_ip, src_port
            server_ip, server_port = dst_ip, dst_port

        counts = {
            "qdcount": dns_proto.get_int("dns.count.queries", base=10) or 0,
            "ancount": dns_proto.get_int("dns.count.answers", base=10) or 0,
            "nscount": dns_proto.get_int("dns.count.auth_rr", base=10) or 0,
            "arcount": dns_proto.get_int("dns.count.add_rr", base=10) or 0,
        }
        questions = _extract_questions(dns_proto)
        rrs, edns0_present, edns0_udp_size = _extract_rrs(dns_proto, pkt.frame_number)

        messages.append(
            DnsMessageRecord(
                frame_number=pkt.frame_number,
                time_epoch=pkt.time_epoch,
                time_relative=pkt.time_relative,
                frame_len=pkt.frame_len,
                ip_version=ip_version,
                ip_hdr_len=ip_hdr_len,
                transport=transport,
                transport_hdr_len=transport_hdr_len,
                transport_payload_len=transport_payload_len,
                tcp_stream=tcp_stream,
                tcp_length_prefix=tcp_length_prefix,
                dns_message_len=dns_message_len,
                src_ip=src_ip,
                dst_ip=dst_ip,
                src_port=src_port,
                dst_port=dst_port,
                client_ip=client_ip,
                client_port=client_port,
                server_ip=server_ip,
                server_port=server_port,
                tx_id=tx_id,
                tx_id_hex=tx_id_hex,
                is_response=is_response,
                flags=flags,
                counts=counts,
                questions=questions,
                rrs=rrs,
                edns0_present=edns0_present,
                edns0_udp_payload_size=edns0_udp_size,
                udp_length=udp_length,
            )
        )
    return messages


def _index_tcp_streams(packets: list[PdmlPacket]) -> dict[int, list[PdmlPacket]]:
    streams: dict[int, list[PdmlPacket]] = {}
    for pkt in packets:
        if pkt.has_outer_proto("icmp") or pkt.has_outer_proto("icmpv6"):
            continue
        tcp = pkt.get_outer_proto("tcp")
        if tcp is None:
            continue
        sid = tcp.get_int("tcp.stream", base=10)
        if sid is None:
            sid = 0
        streams.setdefault(sid, []).append(pkt)
    return streams


def _summarize_tcp_stream(
    stream_packets: list[PdmlPacket],
    client_ip: str,
    client_port: int,
) -> dict[str, Any]:
    """Compute handshake, closure, timestamps, and complete IP+TCP byte accounting for a TCP DNS stream."""
    handshake_frames: list[int] = []
    closure_frames: list[int] = []
    closure_events: list[dict[str, Any]] = []
    fin_dirs: set[str] = set()
    rst_seen = False
    closure_initiator: str | None = None

    total_frame_bytes = 0
    total_ip_hdr_bytes = 0
    total_tcp_hdr_bytes = 0
    total_tcp_payload_bytes = 0
    epochs: list[float] = []

    for pkt in stream_packets:
        tcp = pkt.get_outer_proto("tcp")
        if tcp is None:
            continue
        ip = pkt.get_outer_proto("ip")
        ipv6 = pkt.get_outer_proto("ipv6")
        src_ip = ip.get_show("ip.src") if ip else (ipv6.get_show("ipv6.src") if ipv6 else "")
        ip_hdr = (ip.get_int("ip.hdr_len", base=10) or 20) if ip else (40 if ipv6 else 0)
        tcp_hdr = tcp.get_int("tcp.hdr_len", base=10) or 20
        tcp_len = tcp.get_int("tcp.len", base=10) or 0
        sport = tcp.get_int("tcp.srcport", base=10) or 0
        direction = "client_to_server" if (src_ip == client_ip and sport == client_port) else "server_to_client"

        total_frame_bytes += pkt.frame_len or (ip_hdr + tcp_hdr + tcp_len)
        total_ip_hdr_bytes += ip_hdr
        total_tcp_hdr_bytes += tcp_hdr
        total_tcp_payload_bytes += tcp_len
        if pkt.time_epoch is not None:
            epochs.append(pkt.time_epoch)

        flags_int = tcp.get_int("tcp.flags", base=0) or 0
        syn = bool(flags_int & 0x02) or tcp.get_int("tcp.flags.syn", base=0) == 1
        ack = bool(flags_int & 0x10) or tcp.get_int("tcp.flags.ack", base=0) == 1
        fin = bool(flags_int & 0x01) or tcp.get_int("tcp.flags.fin", base=0) == 1
        rst = bool(flags_int & 0x04) or tcp.get_int("tcp.flags.reset", base=0) == 1

        if syn:
            handshake_frames.append(pkt.frame_number)
        elif len(handshake_frames) == 2 and ack and tcp_len == 0 and not fin and not rst:
            handshake_frames.append(pkt.frame_number)

        if fin or rst or (closure_frames and ack and tcp_len == 0):
            closure_frames.append(pkt.frame_number)
            if closure_initiator is None and (fin or rst):
                closure_initiator = "client" if direction == "client_to_server" else "server"
            if fin:
                fin_dirs.add(direction)
            if rst:
                rst_seen = True
            closure_events.append(
                {
                    "frame_number": pkt.frame_number,
                    "direction": direction,
                    "fin": fin,
                    "rst": rst,
                    "ack": ack,
                    "time_epoch": pkt.time_epoch,
                }
            )

    if rst_seen:
        closure_status = "rst"
    elif len(fin_dirs) == 2:
        closure_status = "graceful_fin_complete"
    elif len(fin_dirs) == 1:
        closure_status = "half_closed_fin_only"
    else:
        closure_status = "not_observed"

    session_duration_ms = (
        round((max(epochs) - min(epochs)) * 1000.0, 3) if len(epochs) >= 2 else None
    )

    return {
        "stream_frames": [p.frame_number for p in stream_packets],
        "packet_count": len(stream_packets),
        "handshake_frames": handshake_frames,
        "closure": {
            "applicable": True,
            "status": closure_status,
            "initiator": closure_initiator,
            "frames": closure_frames,
            "events": closure_events,
        },
        "start_time_epoch": min(epochs) if epochs else None,
        "end_time_epoch": max(epochs) if epochs else None,
        "session_duration_ms": session_duration_ms,
        "total_frame_bytes": total_frame_bytes,
        "total_ip_header_bytes": total_ip_hdr_bytes,
        "total_transport_header_bytes": total_tcp_hdr_bytes,
        "total_tcp_payload_bytes": total_tcp_payload_bytes,
    }


def _pair_dns_exchanges(
    messages: list[DnsMessageRecord],
    tcp_streams: dict[int, list[PdmlPacket]],
) -> list[dict[str, Any]]:
    """Pair DNS queries with their matching responses into structured exchanges."""
    exchanges: list[dict[str, Any]] = []
    unmatched_queries: list[DnsMessageRecord] = []

    for msg in messages:
        if not msg.is_response:
            unmatched_queries.append(msg)
            continue

        q_qname = msg.questions[0]["qname"].lower() if msg.questions else ""
        q_qtype = msg.questions[0]["qtype"] if msg.questions else None

        match_idx: int | None = None
        for idx in range(len(unmatched_queries) - 1, -1, -1):
            cand = unmatched_queries[idx]
            if cand.transport != msg.transport:
                continue
            if cand.server_ip != msg.server_ip or cand.server_port != msg.server_port:
                continue
            if cand.client_ip != msg.client_ip or cand.client_port != msg.client_port:
                continue
            if cand.tx_id != msg.tx_id:
                continue
            if cand.transport == "tcp" and cand.tcp_stream != msg.tcp_stream:
                continue
            cand_qname = cand.questions[0]["qname"].lower() if cand.questions else ""
            cand_qtype = cand.questions[0]["qtype"] if cand.questions else None
            if q_qname and cand_qname and q_qname != cand_qname:
                continue
            if q_qtype is not None and cand_qtype is not None and q_qtype != cand_qtype:
                continue
            match_idx = idx
            break

        query = unmatched_queries.pop(match_idx) if match_idx is not None else None
        exchanges.append(_build_exchange_record(query, msg, tcp_streams))

    # Include any unanswered queries so timeouts/missing responses are visible
    for orphan_q in unmatched_queries:
        exchanges.append(_build_exchange_record(orphan_q, None, tcp_streams))

    exchanges.sort(
        key=lambda e: (
            e["query_frame"] if e["query_frame"] is not None else e["response_frame"] or 0
        )
    )
    for idx, ex in enumerate(exchanges, start=1):
        ex["exchange_id"] = idx
    return exchanges


def _udp_datagram_length(msg: DnsMessageRecord | None) -> int | None:
    if msg is None or msg.transport != "udp":
        return None
    if msg.udp_length is not None:
        return msg.udp_length
    return msg.transport_hdr_len + msg.dns_message_len


def _build_exchange_record(
    query: DnsMessageRecord | None,
    response: DnsMessageRecord | None,
    tcp_streams: dict[int, list[PdmlPacket]],
) -> dict[str, Any]:
    ref = query or response
    assert ref is not None
    primary_q = (
        query.questions[0]
        if (query and query.questions)
        else (response.questions[0] if (response and response.questions) else None)
    )

    rtt_ms: float | None = None
    if (
        query is not None
        and response is not None
        and query.time_epoch is not None
        and response.time_epoch is not None
    ):
        rtt_ms = round((response.time_epoch - query.time_epoch) * 1000.0, 3)

    # Complete traffic accounting including IP + transport headers
    if ref.transport == "tcp" and ref.tcp_stream is not None and ref.tcp_stream in tcp_streams:
        stream_summary = _summarize_tcp_stream(
            tcp_streams[ref.tcp_stream],
            client_ip=ref.client_ip,
            client_port=ref.client_port,
        )
        prefix_bytes = (2 if query is not None else 0) + (2 if response is not None else 0)
        dns_msg_bytes = (query.dns_message_len if query else 0) + (
            response.dns_message_len if response else 0
        )
        ip_hdr_bytes = stream_summary["total_ip_header_bytes"]
        trans_hdr_bytes = stream_summary["total_transport_header_bytes"]
        overhead_bytes = ip_hdr_bytes + trans_hdr_bytes + prefix_bytes
        denom = overhead_bytes + dns_msg_bytes
        traffic = {
            "packet_count": stream_summary["packet_count"],
            "stream_frames": stream_summary["stream_frames"],
            "handshake_frames": stream_summary["handshake_frames"],
            "total_frame_bytes": stream_summary["total_frame_bytes"],
            "total_ip_header_bytes": ip_hdr_bytes,
            "total_transport_header_bytes": trans_hdr_bytes,
            "total_ip_plus_transport_header_bytes": ip_hdr_bytes + trans_hdr_bytes,
            "total_dns_length_prefix_bytes": prefix_bytes,
            "total_dns_message_bytes": dns_msg_bytes,
            "total_protocol_overhead_bytes": overhead_bytes,
            "overhead_ratio": round(overhead_bytes / denom, 4) if denom > 0 else None,
            "session_duration_ms": stream_summary["session_duration_ms"],
        }
        closure = stream_summary["closure"]
        start_epoch = stream_summary["start_time_epoch"]
        first_to_answer_ms = (
            round((response.time_epoch - start_epoch) * 1000.0, 3)
            if (response is not None and response.time_epoch is not None and start_epoch is not None)
            else None
        )
    else:
        msgs = [m for m in (query, response) if m is not None]
        ip_hdr_bytes = sum(m.ip_hdr_len for m in msgs)
        trans_hdr_bytes = sum(m.transport_hdr_len for m in msgs)
        dns_msg_bytes = sum(m.dns_message_len for m in msgs)
        frame_bytes = sum(
            m.frame_len if m.frame_len is not None else (m.ip_hdr_len + m.transport_hdr_len + m.dns_message_len)
            for m in msgs
        )
        overhead_bytes = ip_hdr_bytes + trans_hdr_bytes
        denom = overhead_bytes + dns_msg_bytes
        traffic = {
            "packet_count": len(msgs),
            "stream_frames": [m.frame_number for m in msgs],
            "handshake_frames": [],
            "total_frame_bytes": frame_bytes,
            "total_ip_header_bytes": ip_hdr_bytes,
            "total_transport_header_bytes": trans_hdr_bytes,
            "total_ip_plus_transport_header_bytes": ip_hdr_bytes + trans_hdr_bytes,
            "total_dns_length_prefix_bytes": 0,
            "total_dns_message_bytes": dns_msg_bytes,
            "total_protocol_overhead_bytes": overhead_bytes,
            "overhead_ratio": round(overhead_bytes / denom, 4) if denom > 0 else None,
            "session_duration_ms": rtt_ms,
        }
        closure = {
            "applicable": False,
            "status": "not_applicable_udp_stateless",
            "initiator": None,
            "frames": [],
            "events": [],
        }
        first_to_answer_ms = rtt_ms

    return {
        "exchange_id": 0,
        "transport": ref.transport,
        "tcp_stream": ref.tcp_stream,
        "client_ip": ref.client_ip,
        "client_port": ref.client_port,
        "server_ip": ref.server_ip,
        "server_port": ref.server_port,
        "tx_id": ref.tx_id,
        "tx_id_hex": ref.tx_id_hex,
        "qname": primary_q["qname"] if primary_q else "",
        "qtype": primary_q["qtype"] if primary_q else None,
        "qtype_name": primary_q["qtype_name"] if primary_q else "",
        "qclass": primary_q["qclass"] if primary_q else None,
        "question_wire": primary_q,
        "query_frame": query.frame_number if query else None,
        "response_frame": response.frame_number if response else None,
        "query_timestamp_epoch": query.time_epoch if query else None,
        "response_timestamp_epoch": response.time_epoch if response else None,
        "query_timestamp_relative": query.time_relative if query else None,
        "response_timestamp_relative": response.time_relative if response else None,
        "rtt_ms": rtt_ms,
        "first_to_answer_ms": first_to_answer_ms,
        "query_dns_message_bytes": query.dns_message_len if query is not None else None,
        "response_dns_message_bytes": response.dns_message_len if response is not None else None,
        "query_udp_length": _udp_datagram_length(query),
        "response_udp_length": _udp_datagram_length(response),
        "query_flags": query.flags if query else None,
        "response_flags": response.flags if response else None,
        "query_counts": query.counts if query else None,
        "response_counts": response.counts if response else None,
        "length_prefixes": {
            "applicable": ref.transport == "tcp",
            "query_length_prefix": query.tcp_length_prefix if query else None,
            "response_length_prefix": response.tcp_length_prefix if response else None,
        },
        "edns0": {
            "query_edns0_present": query.edns0_present if query else False,
            "query_edns0_udp_size": query.edns0_udp_payload_size if query else None,
            "response_edns0_present": response.edns0_present if response else False,
            "response_edns0_udp_size": response.edns0_udp_payload_size if response else None,
            "legacy_512b_udp": (
                ref.transport == "udp" and query is not None and not query.edns0_present
            ),
        },
        "rrs": response.rrs if response else [],
        "closure": closure,
        "traffic": traffic,
    }


def _collect_observed_root_ips(exchanges: list[dict[str, Any]]) -> dict[str, list[int]]:
    """Map observed root server IPv4 addresses to the 1-based frames where they were learned."""
    root_ips: dict[str, list[int]] = {}
    for ex in exchanges:
        qname_low = ex["qname"].lower()
        for rr in ex["rrs"]:
            rr_name = rr["name"].lower()
            if rr["type_name"] == "A" and rr["rdata"]:
                if rr_name.endswith("root-servers.net") or qname_low.endswith("root-servers.net"):
                    root_ips.setdefault(rr["rdata"], [])
                    if rr["frame_number"] not in root_ips[rr["rdata"]]:
                        root_ips[rr["rdata"]].append(rr["frame_number"])
    return root_ips


def _select_primary_query_name(
    exchanges: list[dict[str, Any]],
    preferred_qname: str | None = None,
) -> str:
    if preferred_qname:
        return _normalize_qname(preferred_qname)

    # Prefer a queried name that appears across both UDP and TCP and multiple server peers
    stats: dict[str, dict[str, set[str]]] = {}
    for ex in exchanges:
        qn = ex["qname"]
        if not qn or qn == "." or qn.lower().endswith("root-servers.net"):
            continue
        entry = stats.setdefault(qn.lower(), {"transports": set(), "servers": set(), "orig": {qn}})
        entry["transports"].add(ex["transport"])
        entry["servers"].add(ex["server_ip"])

    if not stats:
        for ex in exchanges:
            if ex["qname"]:
                return ex["qname"]
        return ""

    best_key = max(
        stats.keys(),
        key=lambda k: (
            len(stats[k]["transports"]),
            len(stats[k]["servers"]),
            1 if k == "tuoitre.vn" else 0,
        ),
    )
    return sorted(stats[best_key]["orig"])[0]


def _select_three_exchanges(
    exchanges: list[dict[str, Any]],
    target_qname: str,
    observed_root_ips: dict[str, list[int]],
) -> dict[str, Any]:
    """Select the three key exchanges for the same queried name: UDP resolver, TCP resolver, and Root peer."""
    target_low = target_qname.lower()
    matching = [ex for ex in exchanges if ex["qname"].lower() == target_low]

    def _is_root_exchange(ex: dict[str, Any]) -> bool:
        if ex["server_ip"] in observed_root_ips or ex["server_ip"] in KNOWN_ROOT_SERVER_IPV4:
            return True
        # Heuristic: referral-only response (AA=0, RA=0, ANCOUNT=0, NSCOUNT>0) from distinct server
        rflags = ex.get("response_flags") or {}
        rcounts = ex.get("response_counts") or {}
        return (
            rflags.get("ra") == 0
            and rcounts.get("ancount", 0) == 0
            and rcounts.get("nscount", 0) > 0
        )

    udp_resolver = next(
        (ex for ex in matching if ex["transport"] == "udp" and not _is_root_exchange(ex)),
        None,
    )
    tcp_resolver = next(
        (ex for ex in matching if ex["transport"] == "tcp" and not _is_root_exchange(ex)),
        None,
    )
    root_exchanges = [ex for ex in matching if _is_root_exchange(ex)]

    # If still no root exchange found, pick an exchange to a different server IP than resolver
    resolver_ip = (
        udp_resolver["server_ip"]
        if udp_resolver
        else (tcp_resolver["server_ip"] if tcp_resolver else None)
    )
    if not root_exchanges and resolver_ip is not None:
        root_exchanges = [ex for ex in matching if ex["server_ip"] != resolver_ip]

    root_primary = root_exchanges[0] if root_exchanges else None
    root_repeat = root_exchanges[1] if len(root_exchanges) > 1 else None

    selected: list[dict[str, Any]] = []
    for role, ex in (
        ("udp_recursive_resolver", udp_resolver),
        ("tcp_recursive_resolver", tcp_resolver),
        ("root_server_iterative", root_primary),
    ):
        if ex is not None:
            selected.append({"role": role, "exchange": ex})

    comparison_rows: list[dict[str, Any]] = []
    for item in selected:
        ex = item["exchange"]
        tr = ex["traffic"]
        comparison_rows.append(
            {
                "role": item["role"],
                "exchange_id": ex["exchange_id"],
                "qname": ex["qname"],
                "transport": ex["transport"],
                "server_ip": ex["server_ip"],
                "client_port": ex["client_port"],
                "server_port": ex["server_port"],
                "tx_id_hex": ex["tx_id_hex"],
                "query_frame": ex["query_frame"],
                "response_frame": ex["response_frame"],
                "packet_count": tr["packet_count"],
                "total_frame_bytes": tr["total_frame_bytes"],
                "total_ip_header_bytes": tr["total_ip_header_bytes"],
                "total_transport_header_bytes": tr["total_transport_header_bytes"],
                "total_ip_plus_transport_header_bytes": tr["total_ip_plus_transport_header_bytes"],
                "total_dns_length_prefix_bytes": tr["total_dns_length_prefix_bytes"],
                "total_dns_message_bytes": tr["total_dns_message_bytes"],
                "total_protocol_overhead_bytes": tr["total_protocol_overhead_bytes"],
                "overhead_ratio": tr["overhead_ratio"],
                "rtt_ms": ex["rtt_ms"],
                "first_to_answer_ms": ex["first_to_answer_ms"],
                "session_duration_ms": tr["session_duration_ms"],
                "closure_status": ex["closure"]["status"],
            }
        )

    deltas: dict[str, Any] = {}
    if udp_resolver and tcp_resolver:
        u_tr = udp_resolver["traffic"]
        t_tr = tcp_resolver["traffic"]
        deltas["tcp_minus_udp_packets"] = t_tr["packet_count"] - u_tr["packet_count"]
        deltas["tcp_minus_udp_frame_bytes"] = t_tr["total_frame_bytes"] - u_tr["total_frame_bytes"]
        deltas["tcp_minus_udp_header_bytes"] = (
            t_tr["total_ip_plus_transport_header_bytes"]
            - u_tr["total_ip_plus_transport_header_bytes"]
        )
        deltas["tcp_minus_udp_overhead_bytes"] = (
            t_tr["total_protocol_overhead_bytes"] - u_tr["total_protocol_overhead_bytes"]
        )

    return {
        "target_qname": target_qname,
        "matched_exchange_count": len(matching),
        "udp_recursive_resolver": udp_resolver,
        "tcp_recursive_resolver": tcp_resolver,
        "root_server_primary": root_primary,
        "root_server_repeat_debug": root_repeat,
        "comparison": comparison_rows,
        "deltas": deltas,
    }


def _detect_udp_tc_to_tcp_retries(
    exchanges: list[dict[str, Any]],
    observed_root_ips: dict[str, list[int]],
    forced_tcp_exchange: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Detect genuine UDP TC=1 responses followed by TCP retry of the SAME question to the SAME peer."""
    truncated_udp_exchanges = [
        ex
        for ex in exchanges
        if ex["transport"] == "udp"
        and ex.get("response_flags") is not None
        and ex["response_flags"].get("tc") == 1
    ]

    retries: list[dict[str, Any]] = []
    for udp_ex in truncated_udp_exchanges:
        udp_resp_frame = udp_ex["response_frame"] or 0
        udp_qname = udp_ex["qname"].lower()
        udp_qtype = udp_ex["qtype"]
        udp_qclass = udp_ex["qclass"]
        is_root_peer = (
            udp_ex["server_ip"] in observed_root_ips
            or udp_ex["server_ip"] in KNOWN_ROOT_SERVER_IPV4
            or (
                udp_ex.get("response_flags", {}).get("ra") == 0
                and udp_ex.get("response_counts", {}).get("nscount", 0) > 0
            )
        )

        # Find subsequent TCP exchange from same client to same server with exact same question
        tcp_match = next(
            (
                cand
                for cand in exchanges
                if cand["transport"] == "tcp"
                and (cand["query_frame"] or 0) > udp_resp_frame
                and cand["client_ip"] == udp_ex["client_ip"]
                and cand["server_ip"] == udp_ex["server_ip"]
                and cand["qname"].lower() == udp_qname
                and cand["qtype"] == udp_qtype
                and cand["qclass"] == udp_qclass
            ),
            None,
        )

        if tcp_match is not None:
            time_delta_ms: float | None = None
            if (
                udp_ex["response_timestamp_epoch"] is not None
                and tcp_match["query_timestamp_epoch"] is not None
            ):
                time_delta_ms = round(
                    (tcp_match["query_timestamp_epoch"] - udp_ex["response_timestamp_epoch"]) * 1000.0,
                    3,
                )
            total_udp_query_to_tcp_response_ms: float | None = None
            if (
                udp_ex["query_timestamp_epoch"] is not None
                and tcp_match["response_timestamp_epoch"] is not None
            ):
                total_udp_query_to_tcp_response_ms = round(
                    (tcp_match["response_timestamp_epoch"] - udp_ex["query_timestamp_epoch"]) * 1000.0,
                    3,
                )
            retry_entry: dict[str, Any] = {
                "status": "observed",
                "same_peer_verified": True,
                "same_question_verified": True,
                "is_root_peer": is_root_peer,
                "server_ip": udp_ex["server_ip"],
                "qname": udp_ex["qname"],
                "qtype_name": udp_ex["qtype_name"],
                "udp_exchange_id": udp_ex["exchange_id"],
                "udp_query_frame": udp_ex["query_frame"],
                "udp_truncated_response_frame": udp_ex["response_frame"],
                "udp_response_tc_flag": 1,
                "udp_legacy_512b": udp_ex["edns0"]["legacy_512b_udp"],
                "udp_dns_message_bytes": udp_ex["traffic"]["total_dns_message_bytes"],
                "udp_truncated_response_dns_bytes": udp_ex["response_dns_message_bytes"],
                "udp_truncated_response_datagram_bytes": udp_ex["response_udp_length"],
                "tcp_exchange_id": tcp_match["exchange_id"],
                "tcp_handshake_frames": tcp_match["traffic"]["handshake_frames"],
                "tcp_retry_query_frame": tcp_match["query_frame"],
                "tcp_retry_response_frame": tcp_match["response_frame"],
                "tcp_response_tc_flag": (
                    tcp_match["response_flags"]["tc"] if tcp_match.get("response_flags") else None
                ),
                "tcp_length_prefixes": tcp_match["length_prefixes"],
                "time_delta_ms": time_delta_ms,
                "total_udp_query_to_tcp_response_ms": total_udp_query_to_tcp_response_ms,
            }
            if forced_tcp_exchange is not None:
                forced_first_to_answer = forced_tcp_exchange.get("first_to_answer_ms")
                elapsed_diff_ms: float | None = None
                if (
                    total_udp_query_to_tcp_response_ms is not None
                    and forced_first_to_answer is not None
                ):
                    elapsed_diff_ms = round(
                        total_udp_query_to_tcp_response_ms - forced_first_to_answer,
                        3,
                    )
                different_peers = udp_ex["server_ip"] != forced_tcp_exchange["server_ip"]
                retry_entry["forced_tcp_comparison"] = {
                    "forced_tcp_exchange_id": forced_tcp_exchange["exchange_id"],
                    "forced_tcp_server_ip": forced_tcp_exchange["server_ip"],
                    "forced_tcp_qname": forced_tcp_exchange["qname"],
                    "forced_tcp_first_to_answer_ms": forced_first_to_answer,
                    "elapsed_difference_ms": elapsed_diff_ms,
                    "different_peers": different_peers,
                    "note": (
                        f"Descriptive comparison (retry total minus forced TCP first-to-answer) "
                        f"across two different peers ({udp_ex['server_ip']} vs {forced_tcp_exchange['server_ip']})."
                        if different_peers
                        else f"Descriptive comparison (retry total minus forced TCP first-to-answer) for peer {udp_ex['server_ip']}."
                    ),
                }
            retries.append(retry_entry)

    root_retries = [r for r in retries if r["is_root_peer"]]
    return {
        "truncated_udp_response_count": len(truncated_udp_exchanges),
        "truncated_udp_response_frames": [
            ex["response_frame"] for ex in truncated_udp_exchanges if ex["response_frame"] is not None
        ],
        "retries": retries,
        "genuine_root_retry_detected": len(root_retries) > 0,
        "genuine_any_peer_retry_detected": len(retries) > 0,
        "primary_root_retry": root_retries[0] if root_retries else None,
        "status": "observed" if root_retries else ("observed_non_root_only" if retries else "not_observed"),
    }


def _build_observations_and_unknowns(
    exchanges: list[dict[str, Any]],
    three_ex: dict[str, Any],
    tc_retry: dict[str, Any],
    observed_root_ips: dict[str, list[int]],
) -> dict[str, list[dict[str, Any]]]:
    """Explicitly separate frame-backed observations from unknowns/non-observed aspects."""
    observations: list[dict[str, Any]] = []
    unknowns: list[dict[str, Any]] = []

    if three_ex["udp_recursive_resolver"]:
        ex = three_ex["udp_recursive_resolver"]
        frames = [f for f in (ex["query_frame"], ex["response_frame"]) if f is not None]
        observations.append(
            make_evidence(
                f"UDP recursive DNS exchange for {ex['qname']} via {ex['server_ip']}",
                frames,
                details=(
                    f"tx_id={ex['tx_id_hex']}, packets={ex['traffic']['packet_count']}, "
                    f"legacy_512b_udp={ex['edns0']['legacy_512b_udp']}"
                ),
            )
        )
    else:
        unknowns.append(
            {
                "item": f"UDP recursive resolver exchange for {three_ex['target_qname']}",
                "status": "not_observed",
                "reason": "No matching UDP exchange to a recursive resolver was present in this capture.",
            }
        )

    if three_ex["tcp_recursive_resolver"]:
        ex = three_ex["tcp_recursive_resolver"]
        observations.append(
            make_evidence(
                f"TCP DNS exchange (set vc) for {ex['qname']} via {ex['server_ip']}",
                ex["traffic"]["stream_frames"],
                details=(
                    f"tx_id={ex['tx_id_hex']}, packets={ex['traffic']['packet_count']}, "
                    f"len_prefixes={ex['length_prefixes']['query_length_prefix']}/{ex['length_prefixes']['response_length_prefix']}, "
                    f"closure={ex['closure']['status']}"
                ),
            )
        )
        if ex["closure"]["status"] == "not_observed":
            unknowns.append(
                {
                    "item": f"TCP DNS session closure for stream {ex['tcp_stream']}",
                    "status": "unknown",
                    "reason": "No FIN or RST packets were observed for this TCP stream before capture ended.",
                }
            )
    else:
        unknowns.append(
            {
                "item": f"TCP recursive resolver exchange for {three_ex['target_qname']}",
                "status": "not_observed",
                "reason": "No matching TCP exchange to a recursive resolver was present in this capture.",
            }
        )

    if three_ex["root_server_primary"]:
        ex = three_ex["root_server_primary"]
        frames = ex["traffic"]["stream_frames"]
        observations.append(
            make_evidence(
                f"Direct query for {ex['qname']} to root server {ex['server_ip']}",
                frames,
                details=(
                    f"transport={ex['transport']}, rcode={(ex.get('response_flags') or {}).get('rcode_name')}, "
                    f"authority_rrs={(ex.get('response_counts') or {}).get('nscount')}"
                ),
            )
        )
    else:
        unknowns.append(
            {
                "item": f"Root server exchange for {three_ex['target_qname']}",
                "status": "not_observed",
                "reason": "No query to a root nameserver for the target name was observed in this capture.",
            }
        )

    if observed_root_ips:
        for ip, frames in sorted(observed_root_ips.items()):
            observations.append(
                make_evidence(
                    f"Root server IPv4 {ip} observed in capture DNS answer",
                    frames,
                    details="Learned dynamically from root-servers.net A record in capture.",
                )
            )
    else:
        unknowns.append(
            {
                "item": "Dynamic root server IP lookup (a.root-servers.net A record)",
                "status": "not_observed",
                "reason": "No A record for *.root-servers.net was observed in this capture.",
            }
        )

    if tc_retry["genuine_root_retry_detected"] and tc_retry["primary_root_retry"]:
        pr = tc_retry["primary_root_retry"]
        retry_frames = [
            f
            for f in (
                pr["udp_query_frame"],
                pr["udp_truncated_response_frame"],
                *pr["tcp_handshake_frames"],
                pr["tcp_retry_query_frame"],
                pr["tcp_retry_response_frame"],
            )
            if f is not None
        ]
        observations.append(
            make_evidence(
                f"Genuine UDP TC=1 followed by TCP retry of {pr['qname']} ({pr['qtype_name']}) to root peer {pr['server_ip']}",
                retry_frames,
                details=f"time_delta_ms={pr['time_delta_ms']}",
            )
        )
    else:
        reason = (
            "No UDP response with TC=1 was observed; all UDP responses fit within the negotiated payload limit."
            if tc_retry["truncated_udp_response_count"] == 0
            else "UDP TC=1 occurred, but no matching TCP retry of the same question to the same root peer was captured."
        )
        unknowns.append(
            {
                "item": "Genuine UDP TC=1 -> TCP retry to root peer",
                "status": "not_observed",
                "reason": reason,
            }
        )

    # Inherent PCAP observability boundaries
    unknowns.append(
        {
            "item": "Upstream recursive resolution path behind the recursive resolver",
            "status": "unknown",
            "reason": "Client-side packet capture observes only client<->resolver traffic, not resolver-to-authoritative upstream queries.",
        }
    )
    if any(ex["response_frame"] is None for ex in exchanges):
        unanswered = [ex["query_frame"] for ex in exchanges if ex["response_frame"] is None and ex["query_frame"]]
        unknowns.append(
            {
                "item": "Unanswered DNS queries",
                "status": "unknown",
                "reason": f"No response captured for query frame(s) {unanswered}; packet loss vs late reply after capture stop cannot be distinguished from capture alone.",
            }
        )

    return {"observations": observations, "unknowns": unknowns}


def analyze_dns_packets(
    packets: list[PdmlPacket],
    input_path: str = "<memory>",
    input_sha256: str = "",
    query_name: str | None = None,
) -> dict[str, Any]:
    """Run complete DNS lab analysis on parsed PDML packets."""
    messages = _extract_outer_dns_messages(packets)
    tcp_streams = _index_tcp_streams(packets)
    exchanges = _pair_dns_exchanges(messages, tcp_streams)
    observed_root_ips = _collect_observed_root_ips(exchanges)
    target_qname = _select_primary_query_name(exchanges, preferred_qname=query_name)
    three_exchanges = _select_three_exchanges(exchanges, target_qname, observed_root_ips)
    tc_retry = _detect_udp_tc_to_tcp_retries(
        exchanges,
        observed_root_ips,
        forced_tcp_exchange=three_exchanges["tcp_recursive_resolver"],
    )
    obs_unknowns = _build_observations_and_unknowns(
        exchanges,
        three_exchanges,
        tc_retry,
        observed_root_ips,
    )

    all_rrs = [rr for ex in exchanges for rr in ex["rrs"]]
    ignored_quoted_dns_frames = [
        pkt.frame_number for pkt in packets if pkt.has_quoted_proto("dns")
    ]

    return {
        "schema_version": SCHEMA_VERSION,
        "analyzer": "dns",
        "input_file": str(input_path),
        "input_sha256": input_sha256,
        "metrics": {
            "summary": {
                "total_outer_dns_messages": len(messages),
                "total_exchanges": len(exchanges),
                "udp_exchanges": sum(1 for e in exchanges if e["transport"] == "udp"),
                "tcp_exchanges": sum(1 for e in exchanges if e["transport"] == "tcp"),
                "target_qname": target_qname,
                "observed_root_ips": observed_root_ips,
                "ignored_quoted_dns_frames": ignored_quoted_dns_frames,
            },
            "three_exchanges": three_exchanges,
            "udp_tc_to_tcp_retry": tc_retry,
            "exchanges": exchanges,
            "rr_count": len(all_rrs),
        },
        "observations_and_unknowns": obs_unknowns,
        "evidence": obs_unknowns["observations"],
    }


def write_dns_outputs(analysis: dict[str, Any], out_dir: Path) -> dict[str, Any]:
    """Write deterministic DNS JSON and CSV artifacts under `<out_dir>/dns/`."""
    dns_dir = ensure_dir(out_dir / "dns")
    metrics = analysis["metrics"]

    json_path = dns_dir / "dns_analysis.json"
    exchanges_csv = dns_dir / "dns_exchanges.csv"
    comparison_csv = dns_dir / "dns_traffic_comparison.csv"
    rrs_csv = dns_dir / "dns_rrs.csv"

    exchange_rows = [
        {
            "exchange_id": ex["exchange_id"],
            "transport": ex["transport"],
            "tcp_stream": ex["tcp_stream"],
            "client_ip": ex["client_ip"],
            "client_port": ex["client_port"],
            "server_ip": ex["server_ip"],
            "server_port": ex["server_port"],
            "tx_id_hex": ex["tx_id_hex"],
            "qname": ex["qname"],
            "qtype_name": ex["qtype_name"],
            "query_frame": ex["query_frame"],
            "response_frame": ex["response_frame"],
            "query_timestamp_epoch": ex["query_timestamp_epoch"],
            "response_timestamp_epoch": ex["response_timestamp_epoch"],
            "rtt_ms": ex["rtt_ms"],
            "query_flags_hex": (ex["query_flags"] or {}).get("raw_hex"),
            "response_flags_hex": (ex["response_flags"] or {}).get("raw_hex"),
            "tc_flag": (ex["response_flags"] or {}).get("tc"),
            "rcode_name": (ex["response_flags"] or {}).get("rcode_name"),
            "query_len_prefix": ex["length_prefixes"]["query_length_prefix"],
            "response_len_prefix": ex["length_prefixes"]["response_length_prefix"],
            "query_dns_message_bytes": ex["query_dns_message_bytes"],
            "response_dns_message_bytes": ex["response_dns_message_bytes"],
            "query_udp_length": ex["query_udp_length"],
            "response_udp_length": ex["response_udp_length"],
            "legacy_512b_udp": ex["edns0"]["legacy_512b_udp"],
            "closure_status": ex["closure"]["status"],
            "question_wire_hex": (ex["question_wire"] or {}).get("rfc1035_question_hex"),
        }
        for ex in metrics["exchanges"]
    ]
    ex_count, ex_sha = write_csv(
        exchanges_csv,
        [
            "exchange_id",
            "transport",
            "tcp_stream",
            "client_ip",
            "client_port",
            "server_ip",
            "server_port",
            "tx_id_hex",
            "qname",
            "qtype_name",
            "query_frame",
            "response_frame",
            "query_timestamp_epoch",
            "response_timestamp_epoch",
            "rtt_ms",
            "query_flags_hex",
            "response_flags_hex",
            "tc_flag",
            "rcode_name",
            "query_len_prefix",
            "response_len_prefix",
            "query_dns_message_bytes",
            "response_dns_message_bytes",
            "query_udp_length",
            "response_udp_length",
            "legacy_512b_udp",
            "closure_status",
            "question_wire_hex",
        ],
        exchange_rows,
    )

    comp_rows = metrics["three_exchanges"]["comparison"]
    comp_count, comp_sha = write_csv(
        comparison_csv,
        [
            "role",
            "exchange_id",
            "qname",
            "transport",
            "server_ip",
            "client_port",
            "server_port",
            "tx_id_hex",
            "query_frame",
            "response_frame",
            "packet_count",
            "total_frame_bytes",
            "total_ip_header_bytes",
            "total_transport_header_bytes",
            "total_ip_plus_transport_header_bytes",
            "total_dns_length_prefix_bytes",
            "total_dns_message_bytes",
            "total_protocol_overhead_bytes",
            "overhead_ratio",
            "rtt_ms",
            "first_to_answer_ms",
            "session_duration_ms",
            "closure_status",
        ],
        comp_rows,
    )

    rr_rows = [
        {
            "exchange_id": ex["exchange_id"],
            "frame_number": rr["frame_number"],
            "section": rr["section"],
            "name": rr["name"],
            "type_code": rr["type_code"],
            "type_name": rr["type_name"],
            "class_name": rr["class_name"],
            "ttl": rr["ttl"],
            "rdlength": rr["rdlength"],
            "rdata": rr["rdata"],
        }
        for ex in metrics["exchanges"]
        for rr in ex["rrs"]
    ]
    rr_count, rr_sha = write_csv(
        rrs_csv,
        [
            "exchange_id",
            "frame_number",
            "section",
            "name",
            "type_code",
            "type_name",
            "class_name",
            "ttl",
            "rdlength",
            "rdata",
        ],
        rr_rows,
    )

    json_sha = write_json(json_path, analysis)
    return {
        "analyzer": "dns",
        "artifacts": {
            "json": {"path": str(json_path), "sha256": json_sha},
            "exchanges_csv": {"path": str(exchanges_csv), "rows": ex_count, "sha256": ex_sha},
            "comparison_csv": {"path": str(comparison_csv), "rows": comp_count, "sha256": comp_sha},
            "rrs_csv": {"path": str(rrs_csv), "rows": rr_count, "sha256": rr_sha},
        },
    }


def analyze_dns_file(
    input_path: Path,
    out_dir: Path,
    tshark_bin: str = "tshark",
    query_name: str | None = None,
) -> dict[str, Any]:
    """Load capture/PDML file via TShark PDML, run DNS analysis, and write task-local outputs."""
    input_sha = sha256_file(input_path)
    packets = load_packets_from_input(input_path, tshark_bin=tshark_bin)
    analysis = analyze_dns_packets(
        packets,
        input_path=str(input_path),
        input_sha256=input_sha,
        query_name=query_name,
    )
    artifact_info = write_dns_outputs(analysis, out_dir)
    return {"analysis": analysis, **artifact_info}
