"""SMTP over TCP PDML analyzer: handshake, MSS, greeting ACK, dialogue reassembly, IMF, anomalies, teardown."""

from __future__ import annotations

import email.utils
import re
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

SMTP_PORTS: frozenset[int] = frozenset({25, 465, 587, 2525})


@dataclass
class TcpFrameRecord:
    """Normalized TCP packet record within an SMTP TCP stream (1-based frame_number)."""

    frame_number: int
    time_epoch: float | None
    time_relative: float | None
    frame_len: int | None
    stream_id: int
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    direction: str  # "client_to_server" or "server_to_client"
    seq: int | None
    seq_raw: int | None
    ack: int | None
    ack_raw: int | None
    tcp_len: int
    hdr_len: int | None
    window: int | None
    flags_int: int
    syn: bool
    ack_flag: bool
    fin: bool
    rst: bool
    psh: bool
    mss: int | None
    tsval: int | None
    tsecr: int | None
    payload: bytes
    has_smtp_proto: bool
    has_imf_proto: bool
    tshark_retransmission: bool
    tshark_fast_retransmission: bool
    tshark_spurious_retransmission: bool
    tshark_out_of_order: bool
    tshark_dup_ack: bool
    tshark_dup_ack_num: int | None
    tshark_dup_ack_frame: int | None
    tcp_reassembled_frames: list[int] = field(default_factory=list)
    smtp_proto: PdmlProto | None = None
    imf_proto: PdmlProto | None = None

    @property
    def flags_str(self) -> str:
        names: list[str] = []
        if self.syn:
            names.append("SYN")
        if self.fin:
            names.append("FIN")
        if self.rst:
            names.append("RST")
        if self.psh:
            names.append("PSH")
        if self.ack_flag:
            names.append("ACK")
        return ",".join(names) if names else "NONE"


@dataclass
class ReassembledStream:
    """Contiguous deduplicated byte stream with per-byte original 1-based frame attribution."""

    data: bytes
    byte_frames: list[int]  # len == len(data); original 1-based frame delivering each byte
    seq_start: int | None
    unique_payload_frames: list[int]
    retransmitted_frames: list[int]
    frame_byte_ranges: dict[int, tuple[int, int]]  # frame -> (start_offset, end_offset) in data
    retransmission_records: list[dict[str, Any]]


def _extract_ip_endpoints(pkt: PdmlPacket) -> tuple[str, str]:
    ip_proto = pkt.get_outer_proto("ip")
    if ip_proto is not None:
        return ip_proto.get_show("ip.src"), ip_proto.get_show("ip.dst")
    ipv6_proto = pkt.get_outer_proto("ipv6")
    if ipv6_proto is not None:
        return ipv6_proto.get_show("ipv6.src"), ipv6_proto.get_show("ipv6.dst")
    return "", ""


def _parse_flag_bool(tcp_proto: PdmlProto, field_name: str, bitmask: int, flags_int: int) -> bool:
    fld = tcp_proto.find_first(field_name)
    if fld is not None:
        val = safe_int(fld.show, base=0)
        if val is not None:
            return val != 0
        if fld.show.lower() in ("true", "1"):
            return True
        if fld.show.lower() in ("false", "0"):
            return False
    return bool(flags_int & bitmask)


def _extract_tcp_payload(tcp_proto: PdmlProto, pkt: PdmlPacket) -> bytes:
    payload_hex = tcp_proto.get_value("tcp.payload") or tcp_proto.get_show("tcp.payload")
    if payload_hex:
        raw = hex_to_bytes(payload_hex)
        if raw:
            return raw
    # Some PDML outputs place segment data in tcp.segment_data or smtp raw value
    seg_hex = tcp_proto.get_value("tcp.segment_data") or tcp_proto.get_show("tcp.segment_data")
    if seg_hex:
        raw = hex_to_bytes(seg_hex)
        if raw:
            return raw
    smtp_proto = pkt.get_outer_proto("smtp")
    if smtp_proto is not None:
        # Collect raw bytes from smtp fields only when tcp.payload wasn't emitted
        chunks: list[bytes] = []
        for fld in smtp_proto.fields:
            if fld.value:
                chunks.append(hex_to_bytes(fld.value))
        joined = b"".join(chunks)
        if joined:
            return joined
    return b""


def _extract_tcp_reassembled_frames(tcp_proto: PdmlProto) -> list[int]:
    frames: list[int] = []
    for fld in tcp_proto.find_fields("tcp.segment"):
        num = safe_int(fld.show, base=10)
        if num is not None and num >= 1 and num not in frames:
            frames.append(num)
    return sorted(frames)


def _select_smtp_stream_packets(packets: list[PdmlPacket]) -> tuple[int, list[PdmlPacket]]:
    """Select the primary SMTP TCP stream (preferring streams containing <proto name='smtp'>)."""
    streams: dict[int, list[PdmlPacket]] = {}
    smtp_stream_counts: dict[int, int] = {}
    port_stream_counts: dict[int, int] = {}

    for pkt in packets:
        tcp = pkt.get_outer_proto("tcp")
        if tcp is None:
            continue
        stream_id = tcp.get_int("tcp.stream", base=10)
        if stream_id is None:
            stream_id = 0
        streams.setdefault(stream_id, []).append(pkt)
        if pkt.has_outer_proto("smtp") or pkt.has_outer_proto("imf"):
            smtp_stream_counts[stream_id] = smtp_stream_counts.get(stream_id, 0) + 1
        sport = tcp.get_int("tcp.srcport", base=10) or 0
        dport = tcp.get_int("tcp.dstport", base=10) or 0
        if sport in SMTP_PORTS or dport in SMTP_PORTS:
            port_stream_counts[stream_id] = port_stream_counts.get(stream_id, 0) + 1

    if not streams:
        raise ValueError("No TCP packets found in SMTP input.")

    if smtp_stream_counts:
        best_stream = max(
            smtp_stream_counts.keys(),
            key=lambda sid: (smtp_stream_counts[sid], len(streams[sid]), -sid),
        )
        return best_stream, streams[best_stream]

    if port_stream_counts:
        best_stream = max(
            port_stream_counts.keys(),
            key=lambda sid: (port_stream_counts[sid], len(streams[sid]), -sid),
        )
        return best_stream, streams[best_stream]

    best_stream = max(streams.keys(), key=lambda sid: (len(streams[sid]), -sid))
    return best_stream, streams[best_stream]


def _infer_endpoints(stream_packets: list[PdmlPacket]) -> tuple[str, int, str, int]:
    """Identify (client_ip, client_port, server_ip, server_port) for the SMTP TCP stream."""
    # Priority 1: SYN packet (SYN=1, ACK=0) unambiguously identifies client -> server
    for pkt in stream_packets:
        tcp = pkt.get_outer_proto("tcp")
        if tcp is None:
            continue
        flags_int = tcp.get_int("tcp.flags", base=0) or 0
        syn = _parse_flag_bool(tcp, "tcp.flags.syn", 0x02, flags_int)
        ack = _parse_flag_bool(tcp, "tcp.flags.ack", 0x10, flags_int)
        if syn and not ack:
            src_ip, dst_ip = _extract_ip_endpoints(pkt)
            sport = tcp.get_int("tcp.srcport", base=10) or 0
            dport = tcp.get_int("tcp.dstport", base=10) or 0
            return src_ip, sport, dst_ip, dport

    # Priority 2: Well-known SMTP port
    for pkt in stream_packets:
        tcp = pkt.get_outer_proto("tcp")
        if tcp is None:
            continue
        src_ip, dst_ip = _extract_ip_endpoints(pkt)
        sport = tcp.get_int("tcp.srcport", base=10) or 0
        dport = tcp.get_int("tcp.dstport", base=10) or 0
        if dport in SMTP_PORTS:
            return src_ip, sport, dst_ip, dport
        if sport in SMTP_PORTS:
            return dst_ip, dport, src_ip, sport

    # Fallback: First packet's src as client
    first = stream_packets[0]
    tcp = first.get_outer_proto("tcp")
    assert tcp is not None
    src_ip, dst_ip = _extract_ip_endpoints(first)
    return (
        src_ip,
        tcp.get_int("tcp.srcport", base=10) or 0,
        dst_ip,
        tcp.get_int("tcp.dstport", base=10) or 0,
    )


def _build_tcp_records(
    stream_id: int,
    stream_packets: list[PdmlPacket],
    client_ip: str,
    client_port: int,
    server_ip: str,
    server_port: int,
) -> list[TcpFrameRecord]:
    records: list[TcpFrameRecord] = []
    for pkt in stream_packets:
        tcp = pkt.get_outer_proto("tcp")
        if tcp is None:
            continue
        src_ip, dst_ip = _extract_ip_endpoints(pkt)
        sport = tcp.get_int("tcp.srcport", base=10) or 0
        dport = tcp.get_int("tcp.dstport", base=10) or 0
        if src_ip == client_ip and sport == client_port:
            direction = "client_to_server"
        elif src_ip == server_ip and sport == server_port:
            direction = "server_to_client"
        else:
            direction = "client_to_server" if dport == server_port else "server_to_client"

        flags_int = tcp.get_int("tcp.flags", base=0) or 0
        syn = _parse_flag_bool(tcp, "tcp.flags.syn", 0x02, flags_int)
        ack_flag = _parse_flag_bool(tcp, "tcp.flags.ack", 0x10, flags_int)
        fin = _parse_flag_bool(tcp, "tcp.flags.fin", 0x01, flags_int)
        rst = _parse_flag_bool(tcp, "tcp.flags.reset", 0x04, flags_int)
        psh = _parse_flag_bool(tcp, "tcp.flags.push", 0x08, flags_int)

        payload = _extract_tcp_payload(tcp, pkt)
        tcp_len = tcp.get_int("tcp.len", base=10)
        if tcp_len is None:
            tcp_len = len(payload)

        dup_ack_num = tcp.get_int("tcp.analysis.duplicate_ack_num", base=10)
        dup_ack_frame = tcp.get_int("tcp.analysis.duplicate_ack_frame", base=10)
        tshark_dup_ack = (
            tcp.find_first("tcp.analysis.duplicate_ack") is not None
            or dup_ack_num is not None
        )

        rec = TcpFrameRecord(
            frame_number=pkt.frame_number,
            time_epoch=pkt.time_epoch,
            time_relative=pkt.time_relative,
            frame_len=pkt.frame_len,
            stream_id=stream_id,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=sport,
            dst_port=dport,
            direction=direction,
            seq=tcp.get_int("tcp.seq", base=10),
            seq_raw=tcp.get_int("tcp.seq_raw", base=10),
            ack=tcp.get_int("tcp.ack", base=10),
            ack_raw=tcp.get_int("tcp.ack_raw", base=10),
            tcp_len=tcp_len,
            hdr_len=tcp.get_int("tcp.hdr_len", base=10),
            window=tcp.get_int("tcp.window_size", base=10)
            or tcp.get_int("tcp.window_size_value", base=10),
            flags_int=flags_int,
            syn=syn,
            ack_flag=ack_flag,
            fin=fin,
            rst=rst,
            psh=psh,
            mss=tcp.get_int("tcp.options.mss_val", base=10),
            tsval=tcp.get_int("tcp.options.timestamp.tsval", base=10),
            tsecr=tcp.get_int("tcp.options.timestamp.tsecr", base=10),
            payload=payload,
            has_smtp_proto=pkt.has_outer_proto("smtp"),
            has_imf_proto=pkt.has_outer_proto("imf"),
            tshark_retransmission=tcp.find_first("tcp.analysis.retransmission") is not None,
            tshark_fast_retransmission=tcp.find_first("tcp.analysis.fast_retransmission") is not None,
            tshark_spurious_retransmission=tcp.find_first("tcp.analysis.spurious_retransmission") is not None,
            tshark_out_of_order=tcp.find_first("tcp.analysis.out_of_order") is not None,
            tshark_dup_ack=tshark_dup_ack,
            tshark_dup_ack_num=dup_ack_num,
            tshark_dup_ack_frame=dup_ack_frame,
            tcp_reassembled_frames=_extract_tcp_reassembled_frames(tcp),
            smtp_proto=pkt.get_outer_proto("smtp"),
            imf_proto=pkt.get_outer_proto("imf"),
        )
        records.append(rec)
    return records


def _reassemble_direction(
    records: list[TcpFrameRecord],
    direction: str,
) -> ReassembledStream:
    """Reassemble one TCP direction's byte stream in sequence order while deduplicating retransmissions."""
    dir_records = [r for r in records if r.direction == direction and r.tcp_len > 0]
    if not dir_records:
        return ReassembledStream(
            data=b"",
            byte_frames=[],
            seq_start=None,
            unique_payload_frames=[],
            retransmitted_frames=[],
            frame_byte_ranges={},
            retransmission_records=[],
        )

    # Map absolute sequence offset -> (byte_val, first_frame_record)
    byte_map: dict[int, tuple[int, TcpFrameRecord]] = {}
    unique_payload_frames: list[int] = []
    retransmitted_frames: list[int] = []
    retransmission_records: list[dict[str, Any]] = []
    frame_seq_ranges: dict[int, tuple[int, int]] = {}

    fallback_cursor = 1
    for rec in dir_records:
        seq = rec.seq if rec.seq is not None else fallback_cursor
        effective_len = len(rec.payload) if rec.payload else rec.tcp_len
        payload = rec.payload if rec.payload else (b"\x00" * effective_len)
        fallback_cursor = max(fallback_cursor, seq + effective_len)

        overlapping_originals: list[TcpFrameRecord] = []
        new_bytes = 0
        for idx, bval in enumerate(payload):
            pos = seq + idx
            if pos in byte_map:
                orig_rec = byte_map[pos][1]
                if not any(o.frame_number == orig_rec.frame_number for o in overlapping_originals):
                    overlapping_originals.append(orig_rec)
            else:
                byte_map[pos] = (bval, rec)
                new_bytes += 1

        is_tshark_retx = (
            rec.tshark_retransmission
            or rec.tshark_fast_retransmission
            or rec.tshark_spurious_retransmission
        )
        is_overlap_retx = new_bytes == 0 and len(overlapping_originals) > 0

        if is_tshark_retx or is_overlap_retx:
            retransmitted_frames.append(rec.frame_number)
            orig = overlapping_originals[0] if overlapping_originals else None
            if rec.tshark_fast_retransmission:
                retx_type = "fast_retransmission"
            elif rec.tshark_spurious_retransmission:
                retx_type = "spurious_retransmission"
            elif rec.tshark_retransmission:
                retx_type = "retransmission"
            else:
                retx_type = "sequence_overlap_retransmission"

            delta_time: float | None = None
            if orig is not None and rec.time_epoch is not None and orig.time_epoch is not None:
                delta_time = round(rec.time_epoch - orig.time_epoch, 6)

            retransmission_records.append(
                {
                    "kind": "retransmission",
                    "retransmission_type": retx_type,
                    "frame_number": rec.frame_number,
                    "direction": direction,
                    "original_frame": orig.frame_number if orig is not None else None,
                    "original_frames": [o.frame_number for o in overlapping_originals],
                    "seq": rec.seq,
                    "seq_raw": rec.seq_raw,
                    "ack": rec.ack,
                    "ack_raw": rec.ack_raw,
                    "tcp_len": rec.tcp_len,
                    "tsval": rec.tsval,
                    "tsecr": rec.tsecr,
                    "original_tsval": orig.tsval if orig is not None else None,
                    "original_tsecr": orig.tsecr if orig is not None else None,
                    "delta_time_sec": delta_time,
                    "partial_new_bytes": new_bytes,
                }
            )
            if new_bytes > 0:
                unique_payload_frames.append(rec.frame_number)
                frame_seq_ranges[rec.frame_number] = (seq, seq + effective_len)
        else:
            unique_payload_frames.append(rec.frame_number)
            frame_seq_ranges[rec.frame_number] = (seq, seq + effective_len)

    if not byte_map:
        return ReassembledStream(
            data=b"",
            byte_frames=[],
            seq_start=None,
            unique_payload_frames=unique_payload_frames,
            retransmitted_frames=retransmitted_frames,
            frame_byte_ranges={},
            retransmission_records=retransmission_records,
        )

    min_seq = min(byte_map.keys())
    max_seq = max(byte_map.keys())
    buf = bytearray()
    byte_frames: list[int] = []
    for pos in range(min_seq, max_seq + 1):
        if pos in byte_map:
            bval, owner = byte_map[pos]
            buf.append(bval)
            byte_frames.append(owner.frame_number)

    # Compute offset ranges in compacted data for each unique frame
    frame_byte_ranges: dict[int, tuple[int, int]] = {}
    for offset, fnum in enumerate(byte_frames):
        if fnum not in frame_byte_ranges:
            frame_byte_ranges[fnum] = (offset, offset + 1)
        else:
            start_off, _ = frame_byte_ranges[fnum]
            frame_byte_ranges[fnum] = (start_off, offset + 1)

    return ReassembledStream(
        data=bytes(buf),
        byte_frames=byte_frames,
        seq_start=min_seq,
        unique_payload_frames=unique_payload_frames,
        retransmitted_frames=retransmitted_frames,
        frame_byte_ranges=frame_byte_ranges,
        retransmission_records=retransmission_records,
    )


def _split_crlf_lines_with_offsets(data: bytes) -> list[tuple[int, int, bytes]]:
    """Split bytes into lines preserving (start_offset, end_offset_exclusive, line_without_crlf)."""
    lines: list[tuple[int, int, bytes]] = []
    pos = 0
    total = len(data)
    while pos < total:
        nl = data.find(b"\n", pos)
        if nl == -1:
            end = total
            raw_line = data[pos:end]
        else:
            end = nl + 1
            raw_line = data[pos:nl]
            if raw_line.endswith(b"\r"):
                raw_line = raw_line[:-1]
        lines.append((pos, end, raw_line))
        pos = end
    return lines


def _frames_for_span(byte_frames: list[int], start: int, end: int) -> list[int]:
    seen: list[int] = []
    for fnum in byte_frames[start:end]:
        if fnum not in seen:
            seen.append(fnum)
    return seen


def _find_deduped_retx_for_frames(
    frames: list[int],
    retx_records: list[dict[str, Any]],
) -> list[int]:
    frame_set = set(frames)
    deduped: list[int] = []
    for rec in retx_records:
        orig_frames = set(rec.get("original_frames") or [])
        if rec.get("original_frame") is not None:
            orig_frames.add(rec["original_frame"])
        if orig_frames & frame_set:
            if rec["frame_number"] not in deduped:
                deduped.append(rec["frame_number"])
    return sorted(deduped)


def _parse_server_replies(server_stream: ReassembledStream) -> list[dict[str, Any]]:
    """Parse multiline-aware SMTP server replies from reassembled server->client stream."""
    raw_lines = _split_crlf_lines_with_offsets(server_stream.data)
    replies: list[dict[str, Any]] = []
    i = 0
    while i < len(raw_lines):
        start_off, end_off, line_bytes = raw_lines[i]
        text = line_bytes.decode("utf-8", errors="replace")
        match = re.match(r"^(\d{3})([ -]?)(.*)$", text)
        if not match:
            i += 1
            continue
        code = match.group(1)
        sep = match.group(2)
        group_lines = [text]
        group_end = end_off
        if sep == "-":
            i += 1
            while i < len(raw_lines):
                _, next_end, next_bytes = raw_lines[i]
                next_text = next_bytes.decode("utf-8", errors="replace")
                group_lines.append(next_text)
                group_end = next_end
                if next_text.startswith(f"{code} ") or next_text == code:
                    break
                i += 1
        frames = _frames_for_span(server_stream.byte_frames, start_off, group_end)
        deduped = _find_deduped_retx_for_frames(frames, server_stream.retransmission_records)
        replies.append(
            {
                "direction": "server_to_client",
                "kind": "reply",
                "verb_or_code": code,
                "text": "\n".join(group_lines),
                "first_line": group_lines[0],
                "frames": frames,
                "first_frame": frames[0] if frames else None,
                "reassembled": len(frames) > 1,
                "deduped_retransmission_frames": deduped,
            }
        )
        i += 1
    return replies


def _parse_client_commands_and_data(
    client_stream: ReassembledStream,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Parse SMTP client commands and locate the DATA body and `\r\n.\r\n` terminator."""
    raw_lines = _split_crlf_lines_with_offsets(client_stream.data)
    commands: list[dict[str, Any]] = []
    data_info: dict[str, Any] = {
        "has_data_phase": False,
        "data_command_frames": [],
        "data_body_bytes": b"",
        "data_payload_frames": [],
        "data_terminator_frame": None,
        "data_terminator_spanning_frames": [],
        "data_terminator_found": False,
    }

    in_data = False
    data_start_off: int | None = None

    for start_off, end_off, line_bytes in raw_lines:
        if not in_data:
            text = line_bytes.decode("utf-8", errors="replace").strip()
            if not text:
                continue
            verb = text.split(None, 1)[0].upper()
            frames = _frames_for_span(client_stream.byte_frames, start_off, end_off)
            deduped = _find_deduped_retx_for_frames(frames, client_stream.retransmission_records)
            commands.append(
                {
                    "direction": "client_to_server",
                    "kind": "command",
                    "verb_or_code": verb,
                    "text": text,
                    "first_line": text,
                    "frames": frames,
                    "first_frame": frames[0] if frames else None,
                    "reassembled": len(frames) > 1,
                    "deduped_retransmission_frames": deduped,
                }
            )
            if verb == "DATA":
                in_data = True
                data_info["has_data_phase"] = True
                data_info["data_command_frames"] = frames
                data_start_off = end_off
        else:
            if line_bytes == b".":
                # Found DATA terminator line `.\r\n` (preceded by `\r\n` of previous line)
                term_start = max(0, start_off - 2) if start_off >= 2 and client_stream.data[start_off - 2 : start_off] == b"\r\n" else start_off
                term_frames = _frames_for_span(client_stream.byte_frames, term_start, end_off)
                dot_frames = _frames_for_span(client_stream.byte_frames, start_off, end_off)
                body_end = start_off
                body_start = data_start_off if data_start_off is not None else 0
                body_bytes = client_stream.data[body_start:body_end]
                body_frames = _frames_for_span(client_stream.byte_frames, body_start, end_off)
                deduped = _find_deduped_retx_for_frames(dot_frames, client_stream.retransmission_records)

                data_info["data_body_bytes"] = body_bytes
                data_info["data_payload_frames"] = body_frames
                data_info["data_terminator_found"] = True
                data_info["data_terminator_frame"] = dot_frames[-1] if dot_frames else None
                data_info["data_terminator_spanning_frames"] = term_frames

                commands.append(
                    {
                        "direction": "client_to_server",
                        "kind": "data_terminator",
                        "verb_or_code": "DATA_END",
                        "text": "<CRLF>.<CRLF>",
                        "first_line": "<CRLF>.<CRLF>",
                        "frames": dot_frames,
                        "first_frame": dot_frames[0] if dot_frames else None,
                        "reassembled": len(term_frames) > 1,
                        "deduped_retransmission_frames": deduped,
                    }
                )
                in_data = False

    if in_data and data_start_off is not None:
        # Unterminated DATA phase (capture truncated before terminator)
        data_info["data_body_bytes"] = client_stream.data[data_start_off:]
        data_info["data_payload_frames"] = _frames_for_span(
            client_stream.byte_frames,
            data_start_off,
            len(client_stream.data),
        )

    return commands, data_info


def _fallback_dialogue_from_pdml(
    records: list[TcpFrameRecord],
    retx_frame_set: set[int],
) -> list[dict[str, Any]]:
    """Fallback SMTP dialogue extraction from <proto name='smtp'> PDML fields if tcp.payload hex is absent."""
    dialogue: list[dict[str, Any]] = []
    for rec in records:
        if rec.frame_number in retx_frame_set or rec.smtp_proto is None:
            continue
        req_cmds = rec.smtp_proto.find_fields("smtp.req.command")
        req_params = rec.smtp_proto.find_fields("smtp.req.parameter")
        if req_cmds:
            for idx, cmd_fld in enumerate(req_cmds):
                param = req_params[idx].show if idx < len(req_params) else ""
                text = f"{cmd_fld.show} {param}".strip()
                dialogue.append(
                    {
                        "direction": "client_to_server",
                        "kind": "command",
                        "verb_or_code": cmd_fld.show.upper(),
                        "text": text,
                        "first_line": text,
                        "frames": [rec.frame_number],
                        "first_frame": rec.frame_number,
                        "reassembled": False,
                        "deduped_retransmission_frames": [],
                    }
                )
        rsp_codes = rec.smtp_proto.find_fields("smtp.response.code")
        rsp_params = rec.smtp_proto.find_fields("smtp.rsp.parameter")
        if rsp_codes:
            code = rsp_codes[0].show
            lines = [f"{code} {p.show}".strip() for p in rsp_params] or [code]
            dialogue.append(
                {
                    "direction": "server_to_client",
                    "kind": "reply",
                    "verb_or_code": code,
                    "text": "\n".join(lines),
                    "first_line": lines[0],
                    "frames": [rec.frame_number],
                    "first_frame": rec.frame_number,
                    "reassembled": False,
                    "deduped_retransmission_frames": [],
                }
            )
    return dialogue


def _extract_imf_headers(
    records: list[TcpFrameRecord],
    data_body_bytes: bytes,
) -> dict[str, Any]:
    """Extract IMF headers from PDML <proto name='imf'> and/or reassembled DATA payload."""
    imf_frames: list[int] = []
    reassembled_segments: list[int] = []
    headers: dict[str, list[str]] = {}

    for rec in records:
        if rec.has_imf_proto and rec.imf_proto is not None:
            imf_frames.append(rec.frame_number)
            for seg_f in rec.tcp_reassembled_frames:
                if seg_f not in reassembled_segments:
                    reassembled_segments.append(seg_f)
            imf_field_map = {
                "imf.from": "From",
                "imf.to": "To",
                "imf.cc": "Cc",
                "imf.bcc": "Bcc",
                "imf.subject": "Subject",
                "imf.date": "Date",
                "imf.message_id": "Message-ID",
                "imf.mime_version": "MIME-Version",
                "imf.content.type": "Content-Type",
            }
            for pdml_name, canonical in imf_field_map.items():
                for fld in rec.imf_proto.find_fields(pdml_name):
                    val = fld.show.strip()
                    if val:
                        headers.setdefault(canonical, [])
                        if val not in headers[canonical]:
                            headers[canonical].append(val)

    # Also parse RFC 5322 header block directly from reassembled DATA payload
    if data_body_bytes:
        header_sep = data_body_bytes.find(b"\r\n\r\n")
        if header_sep == -1:
            header_sep = data_body_bytes.find(b"\n\n")
        header_block = data_body_bytes[:header_sep] if header_sep != -1 else data_body_bytes
        raw_lines = header_block.decode("utf-8", errors="replace").splitlines()
        unfolded: list[str] = []
        for line in raw_lines:
            if (line.startswith(" ") or line.startswith("\t")) and unfolded:
                unfolded[-1] += " " + line.strip()
            else:
                unfolded.append(line)
        canonical_names = {
            "from": "From",
            "to": "To",
            "cc": "Cc",
            "bcc": "Bcc",
            "subject": "Subject",
            "date": "Date",
            "message-id": "Message-ID",
            "mime-version": "MIME-Version",
            "content-type": "Content-Type",
            "reply-to": "Reply-To",
        }
        for line in unfolded:
            if ":" not in line:
                continue
            k, v = line.split(":", 1)
            key_clean = canonical_names.get(k.strip().lower(), k.strip())
            val_clean = v.strip()
            if val_clean:
                headers.setdefault(key_clean, [])
                if val_clean not in headers[key_clean]:
                    headers[key_clean].append(val_clean)

    return {
        "imf_frames": sorted(imf_frames),
        "primary_imf_frame": imf_frames[-1] if imf_frames else None,
        "tcp_reassembled_segment_frames": sorted(reassembled_segments),
        "headers": headers,
        "from": headers.get("From", [None])[0],
        "to": headers.get("To", []),
        "cc": headers.get("Cc", []),
        "subject": headers.get("Subject", [None])[0],
        "date": headers.get("Date", [None])[0],
        "message_id": headers.get("Message-ID", [None])[0],
    }


def _extract_email_address(raw_value: str | None) -> str | None:
    if not raw_value:
        return None
    # Strip SMTP prefixes like "MAIL FROM:" or "RCPT TO:"
    cleaned = re.sub(r"^(?:MAIL\s+FROM|RCPT\s+TO)\s*:\s*", "", raw_value.strip(), flags=re.IGNORECASE)
    # Remove ESMTP parameters after closing '>'
    angle = re.search(r"<([^>]+)>", cleaned)
    if angle:
        return angle.group(1).strip().lower()
    _, addr = email.utils.parseaddr(cleaned)
    return addr.strip().lower() if addr else None


def _extract_email_addresses(values: list[str]) -> list[str]:
    result: list[str] = []
    for _, addr in email.utils.getaddresses(values):
        low = addr.strip().lower()
        if low and low not in result:
            result.append(low)
    return result


def _analyze_handshake(records: list[TcpFrameRecord]) -> dict[str, Any]:
    syn_rec = next((r for r in records if r.syn and not r.ack_flag), None)
    synack_rec = next((r for r in records if r.syn and r.ack_flag), None)
    ack_rec: TcpFrameRecord | None = None
    if synack_rec is not None:
        ack_rec = next(
            (
                r
                for r in records
                if r.frame_number > synack_rec.frame_number
                and r.direction == "client_to_server"
                and r.ack_flag
                and not r.syn
            ),
            None,
        )

    def _fmt(rec: TcpFrameRecord | None) -> dict[str, Any] | None:
        if rec is None:
            return None
        return {
            "frame_number": rec.frame_number,
            "direction": rec.direction,
            "flags": rec.flags_str,
            "seq": rec.seq,
            "seq_raw": rec.seq_raw,
            "ack": rec.ack,
            "ack_raw": rec.ack_raw,
            "tcp_len": rec.tcp_len,
            "window": rec.window,
            "mss": rec.mss,
            "tsval": rec.tsval,
            "tsecr": rec.tsecr,
            "time_epoch": rec.time_epoch,
        }

    client_mss = syn_rec.mss if syn_rec else None
    server_mss = synack_rec.mss if synack_rec else None
    effective_mss: int | None = None
    if client_mss is not None and server_mss is not None:
        effective_mss = min(client_mss, server_mss)
    elif client_mss is not None:
        effective_mss = client_mss
    elif server_mss is not None:
        effective_mss = server_mss

    arithmetic_valid: bool | None = None
    if syn_rec and synack_rec and ack_rec:
        checks: list[bool] = []
        if syn_rec.seq is not None and synack_rec.ack is not None:
            checks.append(synack_rec.ack == syn_rec.seq + 1)
        if synack_rec.seq is not None and ack_rec.ack is not None:
            checks.append(ack_rec.ack == synack_rec.seq + 1)
        if syn_rec.seq is not None and ack_rec.seq is not None:
            checks.append(ack_rec.seq == syn_rec.seq + 1)
        arithmetic_valid = all(checks) if checks else None

    return {
        "syn": _fmt(syn_rec),
        "syn_ack": _fmt(synack_rec),
        "ack": _fmt(ack_rec),
        "complete": bool(syn_rec and synack_rec and ack_rec),
        "handshake_arithmetic_valid": arithmetic_valid,
        "mss": {
            "client_mss": client_mss,
            "client_mss_frame": syn_rec.frame_number if syn_rec and syn_rec.mss is not None else None,
            "server_mss": server_mss,
            "server_mss_frame": synack_rec.frame_number if synack_rec and synack_rec.mss is not None else None,
            "effective_mss": effective_mss,
        },
    }


def _analyze_greeting_and_ack(
    records: list[TcpFrameRecord],
    dialogue: list[dict[str, Any]],
) -> dict[str, Any]:
    greeting_entry = next(
        (d for d in dialogue if d["kind"] == "reply" and d["verb_or_code"] == "220"),
        None,
    )
    greeting_rec: TcpFrameRecord | None = None
    if greeting_entry and greeting_entry.get("frames"):
        first_f = greeting_entry["frames"][0]
        greeting_rec = next((r for r in records if r.frame_number == first_f), None)
    if greeting_rec is None:
        greeting_rec = next(
            (r for r in records if r.direction == "server_to_client" and r.tcp_len > 0),
            None,
        )

    if greeting_rec is None:
        return {
            "observed": False,
            "greeting_frame": None,
            "greeting_text": None,
            "ack_arithmetic": None,
        }

    # If greeting spanned multiple frames, compute total length across greeting frames
    greeting_frames = greeting_entry["frames"] if greeting_entry and greeting_entry.get("frames") else [greeting_rec.frame_number]
    greeting_frame_recs = [r for r in records if r.frame_number in greeting_frames]
    total_greeting_len = sum(r.tcp_len for r in greeting_frame_recs)
    last_greeting_rec = greeting_frame_recs[-1]

    expected_ack_rel = (
        greeting_rec.seq + total_greeting_len if greeting_rec.seq is not None else None
    )
    expected_ack_raw = (
        greeting_rec.seq_raw + total_greeting_len if greeting_rec.seq_raw is not None else None
    )

    # First client ACK after greeting that acknowledges greeting payload
    client_ack_rec: TcpFrameRecord | None = None
    for rec in records:
        if rec.frame_number <= last_greeting_rec.frame_number:
            continue
        if rec.direction != "client_to_server" or not rec.ack_flag:
            continue
        if expected_ack_rel is not None and rec.ack is not None:
            if rec.ack >= expected_ack_rel:
                client_ack_rec = rec
                break
        else:
            client_ack_rec = rec
            break

    rel_match = (
        expected_ack_rel is not None
        and client_ack_rec is not None
        and client_ack_rec.ack == expected_ack_rel
    )
    raw_match: bool | None = None
    if expected_ack_raw is not None and client_ack_rec is not None and client_ack_rec.ack_raw is not None:
        raw_match = client_ack_rec.ack_raw == expected_ack_raw

    return {
        "observed": True,
        "greeting_frame": greeting_rec.frame_number,
        "greeting_frames": greeting_frames,
        "greeting_text": greeting_entry["text"] if greeting_entry else greeting_rec.payload.decode("utf-8", errors="replace").strip(),
        "greeting_seq": greeting_rec.seq,
        "greeting_seq_raw": greeting_rec.seq_raw,
        "greeting_tcp_len": total_greeting_len,
        "client_ack_frame": client_ack_rec.frame_number if client_ack_rec else None,
        "client_ack_is_pure_ack": (client_ack_rec.tcp_len == 0) if client_ack_rec else None,
        "ack_arithmetic": {
            "expected_client_ack": expected_ack_rel,
            "observed_client_ack": client_ack_rec.ack if client_ack_rec else None,
            "relative_matches": rel_match,
            "expected_client_ack_raw": expected_ack_raw,
            "observed_client_ack_raw": client_ack_rec.ack_raw if client_ack_rec else None,
            "raw_matches": raw_match,
            "formula": (
                f"{greeting_rec.seq} + {total_greeting_len} = {expected_ack_rel}"
                if greeting_rec.seq is not None
                else None
            ),
        },
    }


def _analyze_duplicate_acks(
    records: list[TcpFrameRecord],
    retransmissions: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Detect and map duplicate ACKs (via TShark analysis flags + sequence tracking)."""
    dup_acks: list[dict[str, Any]] = []
    # Track first pure ACK frame for (direction, ack)
    first_ack_by_dir_val: dict[tuple[str, int], TcpFrameRecord] = {}
    last_pure_ack_by_dir: dict[str, TcpFrameRecord] = {}
    inferred_dup_counts: dict[tuple[str, int], int] = {}

    retx_by_seq: dict[int, list[int]] = {}
    for retx in retransmissions:
        seq_val = retx.get("seq")
        if seq_val is not None:
            retx_by_seq.setdefault(seq_val, []).append(retx["frame_number"])

    for rec in records:
        if not rec.ack_flag or rec.ack is None:
            continue

        key = (rec.direction, rec.ack)
        if key not in first_ack_by_dir_val:
            first_ack_by_dir_val[key] = rec

        is_pure_ack = rec.tcp_len == 0 and not rec.syn and not rec.fin and not rec.rst
        inferred_dup = False
        if is_pure_ack:
            prev = last_pure_ack_by_dir.get(rec.direction)
            if (
                prev is not None
                and prev.ack == rec.ack
                and prev.seq == rec.seq
                and prev.window == rec.window
            ):
                inferred_dup = True
            last_pure_ack_by_dir[rec.direction] = rec

        if rec.tshark_dup_ack or inferred_dup:
            inferred_dup_counts[key] = inferred_dup_counts.get(key, 0) + 1
            dup_num = rec.tshark_dup_ack_num or inferred_dup_counts[key]
            orig_ack_frame = rec.tshark_dup_ack_frame
            if orig_ack_frame is None and key in first_ack_by_dir_val:
                orig_ack_frame = first_ack_by_dir_val[key].frame_number

            # Find retransmissions of the requested sequence number occurring after this dup ACK
            matching_retx = [
                fnum for fnum in retx_by_seq.get(rec.ack, []) if fnum > rec.frame_number
            ]
            dup_acks.append(
                {
                    "kind": "duplicate_ack",
                    "frame_number": rec.frame_number,
                    "direction": rec.direction,
                    "dup_ack_num": dup_num,
                    "original_ack_frame": orig_ack_frame,
                    "requested_seq": rec.ack,
                    "seq": rec.seq,
                    "seq_raw": rec.seq_raw,
                    "ack": rec.ack,
                    "ack_raw": rec.ack_raw,
                    "tcp_len": rec.tcp_len,
                    "tsval": rec.tsval,
                    "tsecr": rec.tsecr,
                    "related_retransmission_frames": matching_retx,
                }
            )
    return dup_acks


def _analyze_teardown(records: list[TcpFrameRecord]) -> dict[str, Any]:
    """Extract ordered FIN/ACK (or RST) teardown sequence and verify FIN ACK arithmetic."""
    first_fin_or_rst_idx = next(
        (idx for idx, r in enumerate(records) if r.fin or r.rst),
        None,
    )
    if first_fin_or_rst_idx is None:
        return {
            "observed": False,
            "graceful_fin_complete": False,
            "rst_observed": False,
            "initiator": None,
            "events": [],
            "fin_ack_verifications": [],
        }

    tail = records[first_fin_or_rst_idx:]
    events: list[dict[str, Any]] = []
    fin_recs: list[TcpFrameRecord] = []
    rst_observed = False

    for rec in tail:
        if rec.fin or rec.rst or rec.ack_flag:
            if rec.fin:
                fin_recs.append(rec)
            if rec.rst:
                rst_observed = True
            events.append(
                {
                    "frame_number": rec.frame_number,
                    "direction": rec.direction,
                    "flags": rec.flags_str,
                    "seq": rec.seq,
                    "seq_raw": rec.seq_raw,
                    "ack": rec.ack,
                    "ack_raw": rec.ack_raw,
                    "tcp_len": rec.tcp_len,
                    "tsval": rec.tsval,
                    "tsecr": rec.tsecr,
                    "time_epoch": rec.time_epoch,
                }
            )

    fin_ack_verifications: list[dict[str, Any]] = []
    for fin_rec in fin_recs:
        expected_ack = (
            fin_rec.seq + fin_rec.tcp_len + 1 if fin_rec.seq is not None else None
        )
        opp_dir = "server_to_client" if fin_rec.direction == "client_to_server" else "client_to_server"
        ack_rec = next(
            (
                r
                for r in tail
                if r.frame_number > fin_rec.frame_number
                and r.direction == opp_dir
                and r.ack_flag
                and (expected_ack is None or (r.ack is not None and r.ack >= expected_ack))
            ),
            None,
        )
        fin_ack_verifications.append(
            {
                "fin_frame": fin_rec.frame_number,
                "fin_direction": fin_rec.direction,
                "fin_seq": fin_rec.seq,
                "fin_tcp_len": fin_rec.tcp_len,
                "expected_ack": expected_ack,
                "ack_frame": ack_rec.frame_number if ack_rec else None,
                "observed_ack": ack_rec.ack if ack_rec else None,
                "matches": (
                    expected_ack is not None
                    and ack_rec is not None
                    and ack_rec.ack == expected_ack
                ),
            }
        )

    fin_dirs = {r.direction for r in fin_recs}
    graceful_complete = (
        len(fin_dirs) == 2
        and all(v["matches"] for v in fin_ack_verifications)
        and not rst_observed
    )
    initiator = (
        "client"
        if tail[0].direction == "client_to_server"
        else "server"
    )

    return {
        "observed": True,
        "graceful_fin_complete": graceful_complete,
        "rst_observed": rst_observed,
        "initiator": initiator,
        "events": events,
        "fin_ack_verifications": fin_ack_verifications,
    }


def analyze_smtp_packets(
    packets: list[PdmlPacket],
    input_path: str = "<memory>",
    input_sha256: str = "",
) -> dict[str, Any]:
    """Run full SMTP lab analysis on parsed PDML packets."""
    stream_id, stream_packets = _select_smtp_stream_packets(packets)
    client_ip, client_port, server_ip, server_port = _infer_endpoints(stream_packets)
    records = _build_tcp_records(
        stream_id=stream_id,
        stream_packets=stream_packets,
        client_ip=client_ip,
        client_port=client_port,
        server_ip=server_ip,
        server_port=server_port,
    )

    client_stream = _reassemble_direction(records, "client_to_server")
    server_stream = _reassemble_direction(records, "server_to_client")

    all_retransmissions = sorted(
        client_stream.retransmission_records + server_stream.retransmission_records,
        key=lambda x: x["frame_number"],
    )
    retx_frame_set = {r["frame_number"] for r in all_retransmissions}
    duplicate_acks = _analyze_duplicate_acks(records, all_retransmissions)

    server_replies = _parse_server_replies(server_stream)
    client_commands, data_info = _parse_client_commands_and_data(client_stream)

    if server_replies or client_commands:
        merged_dialogue = sorted(
            server_replies + client_commands,
            key=lambda item: (item["first_frame"] or 0, 0 if item["direction"] == "server_to_client" else 1),
        )
    else:
        merged_dialogue = _fallback_dialogue_from_pdml(records, retx_frame_set)

    ordered_dialogue: list[dict[str, Any]] = []
    for idx, entry in enumerate(merged_dialogue, start=1):
        ordered_dialogue.append(
            {
                "order": idx,
                "direction": entry["direction"],
                "kind": entry["kind"],
                "verb_or_code": entry["verb_or_code"],
                "text": entry["text"],
                "first_line": entry["first_line"],
                "frames": entry["frames"],
                "reassembled": entry["reassembled"],
                "deduped_retransmission_frames": entry["deduped_retransmission_frames"],
            }
        )

    handshake = _analyze_handshake(records)
    greeting = _analyze_greeting_and_ack(records, ordered_dialogue)
    imf = _extract_imf_headers(records, data_info["data_body_bytes"])
    teardown = _analyze_teardown(records)

    # Envelope extraction from ordered SMTP commands
    mail_from_entries = [d for d in ordered_dialogue if d["kind"] == "command" and d["verb_or_code"] == "MAIL"]
    rcpt_to_entries = [d for d in ordered_dialogue if d["kind"] == "command" and d["verb_or_code"] == "RCPT"]

    envelope_mail_from_raw = mail_from_entries[0]["text"] if mail_from_entries else None
    envelope_mail_from = _extract_email_address(envelope_mail_from_raw)
    envelope_mail_from_frames = mail_from_entries[0]["frames"] if mail_from_entries else []

    envelope_rcpt_to_raw = [e["text"] for e in rcpt_to_entries]
    envelope_rcpt_to = [
        addr for addr in (_extract_email_address(t) for t in envelope_rcpt_to_raw) if addr
    ]
    envelope_rcpt_to_frames = sorted(
        {f for e in rcpt_to_entries for f in e["frames"]}
    )

    imf_from_addr = _extract_email_address(imf["from"])
    imf_to_addrs = _extract_email_addresses(imf["to"])
    imf_cc_addrs = _extract_email_addresses(imf["cc"])

    envelope_vs_imf = {
        "envelope": {
            "mail_from_raw": envelope_mail_from_raw,
            "mail_from": envelope_mail_from,
            "mail_from_frames": envelope_mail_from_frames,
            "rcpt_to_raw": envelope_rcpt_to_raw,
            "rcpt_to": envelope_rcpt_to,
            "rcpt_to_frames": envelope_rcpt_to_frames,
        },
        "imf": {
            "imf_frames": imf["imf_frames"],
            "primary_imf_frame": imf["primary_imf_frame"],
            "tcp_reassembled_segment_frames": imf["tcp_reassembled_segment_frames"],
            "from_raw": imf["from"],
            "from_address": imf_from_addr,
            "to_raw": imf["to"],
            "to_addresses": imf_to_addrs,
            "cc_raw": imf["cc"],
            "cc_addresses": imf_cc_addrs,
            "subject": imf["subject"],
            "date": imf["date"],
            "message_id": imf["message_id"],
            "headers": imf["headers"],
        },
        "comparison": {
            "sender_matches": (
                envelope_mail_from is not None
                and imf_from_addr is not None
                and envelope_mail_from == imf_from_addr
            ),
            "recipients_match_to": (
                bool(envelope_rcpt_to)
                and set(envelope_rcpt_to) == set(imf_to_addrs)
            ),
            "recipients_covered_by_to_or_cc": (
                bool(envelope_rcpt_to)
                and set(envelope_rcpt_to).issubset(set(imf_to_addrs) | set(imf_cc_addrs))
            ),
        },
    }

    # Payload frame counts
    all_payload_frames = [r.frame_number for r in records if r.tcp_len > 0]
    c2s_payload_frames = [r.frame_number for r in records if r.direction == "client_to_server" and r.tcp_len > 0]
    s2c_payload_frames = [r.frame_number for r in records if r.direction == "server_to_client" and r.tcp_len > 0]
    unique_payload_frames = sorted(
        set(client_stream.unique_payload_frames) | set(server_stream.unique_payload_frames)
    )
    retransmitted_payload_frames = sorted(
        set(client_stream.retransmitted_frames) | set(server_stream.retransmitted_frames)
    )
    data_unique_frames = list(data_info["data_payload_frames"])
    data_retx_frames = _find_deduped_retx_for_frames(
        data_unique_frames,
        client_stream.retransmission_records,
    )

    payload_counts = {
        "total_stream_frames": len(records),
        "total_payload_frames": len(all_payload_frames),
        "unique_payload_frames": len(unique_payload_frames),
        "retransmitted_payload_frames": len(retransmitted_payload_frames),
        "client_to_server_payload_frames": len(c2s_payload_frames),
        "server_to_client_payload_frames": len(s2c_payload_frames),
        "data_phase_unique_payload_frames": len(data_unique_frames),
        "data_phase_retransmitted_frames": len(data_retx_frames),
        "data_phase_total_payload_frames": len(data_unique_frames) + len(data_retx_frames),
        "data_phase_frame_numbers": data_unique_frames,
        "data_phase_retransmitted_frame_numbers": data_retx_frames,
    }

    data_terminator_and_imf = {
        "data_command_frames": data_info["data_command_frames"],
        "data_terminator_found": data_info["data_terminator_found"],
        "data_terminator_frame": data_info["data_terminator_frame"],
        "data_terminator_spanning_frames": data_info["data_terminator_spanning_frames"],
        "imf_frames": imf["imf_frames"],
        "primary_imf_frame": imf["primary_imf_frame"],
        "tcp_reassembled_segment_frames": imf["tcp_reassembled_segment_frames"],
        "same_frame": (
            data_info["data_terminator_frame"] is not None
            and imf["primary_imf_frame"] is not None
            and data_info["data_terminator_frame"] == imf["primary_imf_frame"]
        ),
    }

    # Timestamps & connection summary
    epochs = [r.time_epoch for r in records if r.time_epoch is not None]
    duration_sec = round(max(epochs) - min(epochs), 6) if len(epochs) >= 2 else None
    connection = {
        "tcp_stream": stream_id,
        "client_ip": client_ip,
        "client_port": client_port,
        "server_ip": server_ip,
        "server_port": server_port,
        "total_frames": len(records),
        "client_to_server_frames": sum(1 for r in records if r.direction == "client_to_server"),
        "server_to_client_frames": sum(1 for r in records if r.direction == "server_to_client"),
        "first_frame": records[0].frame_number if records else None,
        "last_frame": records[-1].frame_number if records else None,
        "start_time_epoch": min(epochs) if epochs else None,
        "end_time_epoch": max(epochs) if epochs else None,
        "duration_sec": duration_sec,
    }

    # Build explicit evidence list with 1-based frame references
    evidence: list[dict[str, Any]] = []
    hs_frames = [
        handshake[k]["frame_number"]
        for k in ("syn", "syn_ack", "ack")
        if handshake[k] is not None
    ]
    if hs_frames:
        evidence.append(
            make_evidence(
                "TCP three-way handshake and MSS negotiation",
                hs_frames,
                details=(
                    f"client_mss={handshake['mss']['client_mss']}, "
                    f"server_mss={handshake['mss']['server_mss']}"
                ),
            )
        )
    if greeting["observed"] and greeting["greeting_frame"]:
        g_frames = list(greeting["greeting_frames"])
        if greeting["client_ack_frame"]:
            g_frames.append(greeting["client_ack_frame"])
        evidence.append(
            make_evidence(
                "SMTP 220 server greeting and client ACK arithmetic",
                g_frames,
                details=str(greeting["ack_arithmetic"].get("formula") or ""),
            )
        )
    if data_terminator_and_imf["data_terminator_frame"]:
        dt_frames = [data_terminator_and_imf["data_terminator_frame"]]
        if data_terminator_and_imf["primary_imf_frame"]:
            dt_frames.append(data_terminator_and_imf["primary_imf_frame"])
        evidence.append(
            make_evidence(
                "SMTP DATA terminator (<CRLF>.<CRLF>) and IMF reassembled frame",
                dt_frames,
                details=(
                    f"terminator_frame={data_terminator_and_imf['data_terminator_frame']}, "
                    f"imf_frame={data_terminator_and_imf['primary_imf_frame']}"
                ),
            )
        )
    if all_retransmissions:
        retx_ev_frames = [r["frame_number"] for r in all_retransmissions]
        retx_ev_frames.extend(
            r["original_frame"] for r in all_retransmissions if r["original_frame"] is not None
        )
        evidence.append(
            make_evidence(
                "TCP retransmissions mapped to original segments",
                retx_ev_frames,
                details=f"count={len(all_retransmissions)}",
            )
        )
    if duplicate_acks:
        dup_ev_frames = [d["frame_number"] for d in duplicate_acks]
        dup_ev_frames.extend(
            d["original_ack_frame"] for d in duplicate_acks if d["original_ack_frame"] is not None
        )
        evidence.append(
            make_evidence(
                "TCP duplicate ACKs mapped to original ACK",
                dup_ev_frames,
                details=f"count={len(duplicate_acks)}",
            )
        )
    if teardown["observed"] and teardown["events"]:
        evidence.append(
            make_evidence(
                "TCP FIN/ACK teardown sequence",
                [e["frame_number"] for e in teardown["events"]],
                details=f"graceful_complete={teardown['graceful_fin_complete']}",
            )
        )

    return {
        "schema_version": SCHEMA_VERSION,
        "analyzer": "smtp",
        "input_file": str(input_path),
        "input_sha256": input_sha256,
        "metrics": {
            "connection": connection,
            "handshake": handshake,
            "greeting": greeting,
            "dialogue": ordered_dialogue,
            "payload_counts": payload_counts,
            "envelope_vs_imf": envelope_vs_imf,
            "data_terminator_and_imf": data_terminator_and_imf,
            "retransmissions": all_retransmissions,
            "duplicate_acks": duplicate_acks,
            "teardown": teardown,
        },
        "evidence": evidence,
    }


def write_smtp_outputs(analysis: dict[str, Any], out_dir: Path) -> dict[str, Any]:
    """Write deterministic SMTP JSON and CSV artifacts under `<out_dir>/smtp/`."""
    smtp_dir = ensure_dir(out_dir / "smtp")
    metrics = analysis["metrics"]

    json_path = smtp_dir / "smtp_analysis.json"
    dialogue_csv = smtp_dir / "smtp_dialogue.csv"
    anomalies_csv = smtp_dir / "smtp_anomalies.csv"
    lifecycle_csv = smtp_dir / "smtp_lifecycle.csv"

    dialogue_rows = [
        {
            "order": d["order"],
            "direction": d["direction"],
            "kind": d["kind"],
            "verb_or_code": d["verb_or_code"],
            "frames": d["frames"],
            "reassembled": d["reassembled"],
            "deduped_retransmission_frames": d["deduped_retransmission_frames"],
            "first_line": d["first_line"],
        }
        for d in metrics["dialogue"]
    ]
    dlg_count, dlg_sha = write_csv(
        dialogue_csv,
        [
            "order",
            "direction",
            "kind",
            "verb_or_code",
            "frames",
            "reassembled",
            "deduped_retransmission_frames",
            "first_line",
        ],
        dialogue_rows,
    )

    anomaly_rows: list[dict[str, Any]] = []
    for r in metrics["retransmissions"]:
        anomaly_rows.append(
            {
                "kind": r["retransmission_type"],
                "frame_number": r["frame_number"],
                "direction": r["direction"],
                "original_frame": r["original_frame"],
                "dup_ack_num": "",
                "seq": r["seq"],
                "seq_raw": r["seq_raw"],
                "ack": r["ack"],
                "ack_raw": r["ack_raw"],
                "tcp_len": r["tcp_len"],
                "tsval": r["tsval"],
                "tsecr": r["tsecr"],
                "delta_time_sec": r["delta_time_sec"],
            }
        )
    for d in metrics["duplicate_acks"]:
        anomaly_rows.append(
            {
                "kind": "duplicate_ack",
                "frame_number": d["frame_number"],
                "direction": d["direction"],
                "original_frame": d["original_ack_frame"],
                "dup_ack_num": d["dup_ack_num"],
                "seq": d["seq"],
                "seq_raw": d["seq_raw"],
                "ack": d["ack"],
                "ack_raw": d["ack_raw"],
                "tcp_len": d["tcp_len"],
                "tsval": d["tsval"],
                "tsecr": d["tsecr"],
                "delta_time_sec": "",
            }
        )
    anomaly_rows.sort(key=lambda row: row["frame_number"])
    anom_count, anom_sha = write_csv(
        anomalies_csv,
        [
            "kind",
            "frame_number",
            "direction",
            "original_frame",
            "dup_ack_num",
            "seq",
            "seq_raw",
            "ack",
            "ack_raw",
            "tcp_len",
            "tsval",
            "tsecr",
            "delta_time_sec",
        ],
        anomaly_rows,
    )

    lifecycle_rows: list[dict[str, Any]] = []
    hs = metrics["handshake"]
    for stage in ("syn", "syn_ack", "ack"):
        item = hs.get(stage)
        if item:
            lifecycle_rows.append(
                {
                    "phase": f"handshake_{stage}",
                    "frame_number": item["frame_number"],
                    "direction": item["direction"],
                    "flags": item["flags"],
                    "seq": item["seq"],
                    "ack": item["ack"],
                    "tcp_len": item["tcp_len"],
                    "detail": f"mss={item['mss']}" if item["mss"] is not None else "",
                }
            )
    gr = metrics["greeting"]
    if gr.get("observed") and gr.get("greeting_frame"):
        lifecycle_rows.append(
            {
                "phase": "server_greeting_220",
                "frame_number": gr["greeting_frame"],
                "direction": "server_to_client",
                "flags": "PSH,ACK",
                "seq": gr["greeting_seq"],
                "ack": "",
                "tcp_len": gr["greeting_tcp_len"],
                "detail": gr["ack_arithmetic"].get("formula") or "",
            }
        )
        if gr.get("client_ack_frame"):
            lifecycle_rows.append(
                {
                    "phase": "client_greeting_ack",
                    "frame_number": gr["client_ack_frame"],
                    "direction": "client_to_server",
                    "flags": "ACK",
                    "seq": "",
                    "ack": gr["ack_arithmetic"].get("observed_client_ack"),
                    "tcp_len": "",
                    "detail": f"matches={gr['ack_arithmetic'].get('relative_matches')}",
                }
            )
    dt = metrics["data_terminator_and_imf"]
    if dt.get("data_terminator_frame"):
        lifecycle_rows.append(
            {
                "phase": "data_terminator",
                "frame_number": dt["data_terminator_frame"],
                "direction": "client_to_server",
                "flags": "PSH,ACK",
                "seq": "",
                "ack": "",
                "tcp_len": "",
                "detail": f"imf_frame={dt.get('primary_imf_frame')}",
            }
        )
    for ev in metrics["teardown"].get("events", []):
        lifecycle_rows.append(
            {
                "phase": "teardown",
                "frame_number": ev["frame_number"],
                "direction": ev["direction"],
                "flags": ev["flags"],
                "seq": ev["seq"],
                "ack": ev["ack"],
                "tcp_len": ev["tcp_len"],
                "detail": f"tsval={ev['tsval']},tsecr={ev['tsecr']}" if ev["tsval"] is not None else "",
            }
        )
    lc_count, lc_sha = write_csv(
        lifecycle_csv,
        ["phase", "frame_number", "direction", "flags", "seq", "ack", "tcp_len", "detail"],
        lifecycle_rows,
    )

    json_sha = write_json(json_path, analysis)
    return {
        "analyzer": "smtp",
        "artifacts": {
            "json": {"path": str(json_path), "sha256": json_sha},
            "dialogue_csv": {"path": str(dialogue_csv), "rows": dlg_count, "sha256": dlg_sha},
            "anomalies_csv": {"path": str(anomalies_csv), "rows": anom_count, "sha256": anom_sha},
            "lifecycle_csv": {"path": str(lifecycle_csv), "rows": lc_count, "sha256": lc_sha},
        },
    }


def analyze_smtp_file(
    input_path: Path,
    out_dir: Path,
    tshark_bin: str = "tshark",
) -> dict[str, Any]:
    """Load capture/PDML file via TShark PDML, run SMTP analysis, and write task-local outputs."""
    input_sha = sha256_file(input_path)
    packets = load_packets_from_input(input_path, tshark_bin=tshark_bin)
    analysis = analyze_smtp_packets(packets, input_path=str(input_path), input_sha256=input_sha)
    artifact_info = write_smtp_outputs(analysis, out_dir)
    return {"analysis": analysis, **artifact_info}
