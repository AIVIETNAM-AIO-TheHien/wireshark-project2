"""TShark PDML invocation and XML parser with outer-vs-quoted protocol separation."""

from __future__ import annotations

import io
import shutil
import subprocess
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO, Iterator, Sequence

from .utils import safe_float, safe_int

TSHARK_PDML_PREFS: tuple[str, ...] = (
    "tcp.relative_sequence_numbers:TRUE",
    "tcp.desegment_tcp_streams:TRUE",
)

# Protocols that may appear inside an ICMP error's quoted payload.
_QUOTABLE_PROTOS: frozenset[str] = frozenset(
    {
        "ip",
        "ipv6",
        "udp",
        "tcp",
        "icmp",
        "icmpv6",
        "dns",
        "smtp",
        "imf",
        "data",
        "_ws.malformed",
    }
)


@dataclass
class PdmlField:
    """Single PDML <field> node with nested child fields and nested protocols."""

    name: str
    showname: str = ""
    show: str = ""
    value: str = ""
    pos: int | None = None
    size: int | None = None
    unmaskedvalue: str = ""
    children: list[PdmlField] = field(default_factory=list)
    nested_protos: list[PdmlProto] = field(default_factory=list)

    def iter_fields(self, include_nested_protos: bool = False) -> Iterator[PdmlField]:
        """Yield this field and all descendant fields depth-first."""
        yield self
        for child in self.children:
            yield from child.iter_fields(include_nested_protos=include_nested_protos)
        if include_nested_protos:
            for proto in self.nested_protos:
                yield from proto.iter_fields(include_nested_protos=True)

    def iter_nested_protos(self) -> Iterator[PdmlProto]:
        """Yield any <proto> elements nested beneath this field."""
        for proto in self.nested_protos:
            yield proto
            yield from proto.iter_nested_protos()
        for child in self.children:
            yield from child.iter_nested_protos()


@dataclass
class PdmlProto:
    """Single PDML <proto> node."""

    name: str
    showname: str = ""
    show: str = ""
    pos: int | None = None
    size: int | None = None
    fields: list[PdmlField] = field(default_factory=list)
    nested_protos: list[PdmlProto] = field(default_factory=list)

    def iter_fields(self, include_nested_protos: bool = False) -> Iterator[PdmlField]:
        """Yield all fields inside this protocol.

        By default, does NOT descend into nested <proto> elements so outer ICMP
        lookups never accidentally match quoted IP/UDP/ICMP/DNS fields.
        """
        for fld in self.fields:
            yield from fld.iter_fields(include_nested_protos=include_nested_protos)
        if include_nested_protos:
            for proto in self.nested_protos:
                yield from proto.iter_fields(include_nested_protos=True)

    def iter_nested_protos(self) -> Iterator[PdmlProto]:
        """Yield all nested <proto> nodes inside this protocol (direct or inside fields)."""
        for proto in self.nested_protos:
            yield proto
            yield from proto.iter_nested_protos()
        for fld in self.fields:
            yield from fld.iter_nested_protos()

    def find_fields(self, name: str, include_nested_protos: bool = False) -> list[PdmlField]:
        """Return all fields matching exact PDML field name."""
        return [f for f in self.iter_fields(include_nested_protos=include_nested_protos) if f.name == name]

    def find_first(self, name: str, include_nested_protos: bool = False) -> PdmlField | None:
        """Return first field matching exact PDML field name, or None."""
        for fld in self.iter_fields(include_nested_protos=include_nested_protos):
            if fld.name == name:
                return fld
        return None

    def get_show(self, name: str, default: str = "") -> str:
        """Return `show` attribute of first matching field, or default."""
        fld = self.find_first(name)
        return fld.show if fld is not None else default

    def get_value(self, name: str, default: str = "") -> str:
        """Return raw hex `value` attribute of first matching field, or default."""
        fld = self.find_first(name)
        return fld.value if fld is not None else default

    def get_int(self, name: str, base: int = 0) -> int | None:
        """Return integer parsed from first matching field's `show` (or `value`/`unmaskedvalue`)."""
        fld = self.find_first(name)
        if fld is None:
            return None
        show_norm = fld.show.strip().lower()
        if show_norm == "true":
            return 1
        if show_norm == "false":
            return 0
        val = safe_int(fld.show, base=base)
        if val is not None:
            return val
        if fld.value:
            val = safe_int(fld.value, base=16)
            if val is not None:
                return val
        if fld.unmaskedvalue:
            return safe_int(fld.unmaskedvalue, base=16)
        return None


@dataclass
class PdmlPacket:
    """Parsed PDML <packet> with strict separation of outer vs quoted protocols."""

    frame_number: int
    time_epoch: float | None
    time_relative: float | None
    frame_len: int | None
    cap_len: int | None
    protocols_str: str
    outer_protos: list[PdmlProto] = field(default_factory=list)
    quoted_protos: list[PdmlProto] = field(default_factory=list)

    def get_outer_proto(self, name: str) -> PdmlProto | None:
        """Return first outer protocol with exact name, or None."""
        for proto in self.outer_protos:
            if proto.name == name:
                return proto
        return None

    def get_outer_protos(self, name: str) -> list[PdmlProto]:
        """Return all outer protocols matching exact name."""
        return [p for p in self.outer_protos if p.name == name]

    def has_outer_proto(self, name: str) -> bool:
        """Return True if an outer protocol with exact name is present."""
        return self.get_outer_proto(name) is not None

    def get_quoted_proto(self, name: str) -> PdmlProto | None:
        """Return first quoted protocol (inside ICMP error payload) with exact name."""
        for proto in self.quoted_protos:
            if proto.name == name:
                return proto
        return None

    def get_quoted_protos(self, name: str) -> list[PdmlProto]:
        """Return all quoted protocols matching exact name."""
        return [p for p in self.quoted_protos if p.name == name]

    def has_quoted_proto(self, name: str) -> bool:
        """Return True if a quoted protocol with exact name is present."""
        return self.get_quoted_proto(name) is not None


class TSharkError(RuntimeError):
    """Raised when TShark is unavailable or fails to export PDML."""


def build_tshark_pdml_argv(
    pcap_path: Path,
    tshark_bin: str = "tshark",
    extra_args: Sequence[str] = (),
) -> list[str]:
    """Build safe argv list for TShark two-pass PDML export with TCP reassembly."""
    argv = [
        tshark_bin,
        "-n",
        "-2",
        "-r",
        str(pcap_path),
        "-T",
        "pdml",
    ]
    for pref in TSHARK_PDML_PREFS:
        argv.extend(["-o", pref])
    if extra_args:
        argv.extend(extra_args)
    return argv


def _parse_field_elem(elem: ET.Element) -> PdmlField:
    fld = PdmlField(
        name=elem.attrib.get("name", ""),
        showname=elem.attrib.get("showname", ""),
        show=elem.attrib.get("show", ""),
        value=elem.attrib.get("value", ""),
        pos=safe_int(elem.attrib.get("pos"), base=10),
        size=safe_int(elem.attrib.get("size"), base=10),
        unmaskedvalue=elem.attrib.get("unmaskedvalue", ""),
    )
    for child in elem:
        if child.tag == "field":
            fld.children.append(_parse_field_elem(child))
        elif child.tag == "proto":
            fld.nested_protos.append(_parse_proto_elem(child))
    return fld


def _parse_proto_elem(elem: ET.Element) -> PdmlProto:
    proto = PdmlProto(
        name=elem.attrib.get("name", ""),
        showname=elem.attrib.get("showname", ""),
        show=elem.attrib.get("show", ""),
        pos=safe_int(elem.attrib.get("pos"), base=10),
        size=safe_int(elem.attrib.get("size"), base=10),
    )
    for child in elem:
        if child.tag == "field":
            proto.fields.append(_parse_field_elem(child))
        elif child.tag == "proto":
            proto.nested_protos.append(_parse_proto_elem(child))
    return proto


def _split_outer_and_quoted_protos(raw_protos: list[PdmlProto]) -> tuple[list[PdmlProto], list[PdmlProto]]:
    """Separate outer packet protocols from quoted payload protocols in ICMP errors.

    Handles both Wireshark PDML layouts:
    1. Modern layout: quoted <proto name="ip">, <proto name="udp">, etc. nested
       inside <proto name="icmp"> / <proto name="icmpv6">.
    2. Sibling layout: quoted <proto name="ip">, <proto name="udp">, etc. emitted
       as sibling <proto> nodes immediately after <proto name="icmp"> / <proto name="icmpv6">.
    """
    outer: list[PdmlProto] = []
    quoted: list[PdmlProto] = []
    seen_outer_icmp = False

    for proto in raw_protos:
        if seen_outer_icmp:
            if proto.name in _QUOTABLE_PROTOS:
                quoted.append(proto)
                quoted.extend(proto.iter_nested_protos())
                continue
        outer.append(proto)
        if proto.name in ("icmp", "icmpv6"):
            seen_outer_icmp = True
            for nested in proto.iter_nested_protos():
                quoted.append(nested)

    return outer, quoted


def _packet_from_element(packet_elem: ET.Element, fallback_index: int) -> PdmlPacket:
    raw_protos = [_parse_proto_elem(child) for child in packet_elem if child.tag == "proto"]
    outer_protos, quoted_protos = _split_outer_and_quoted_protos(raw_protos)

    frame_proto = next((p for p in outer_protos if p.name == "frame"), None)
    geninfo_proto = next((p for p in outer_protos if p.name == "geninfo"), None)

    frame_number: int | None = None
    time_epoch: float | None = None
    time_relative: float | None = None
    frame_len: int | None = None
    cap_len: int | None = None
    protocols_str = ""

    if frame_proto is not None:
        frame_number = frame_proto.get_int("frame.number", base=10)
        time_epoch = safe_float(frame_proto.get_show("frame.time_epoch"))
        time_relative = safe_float(frame_proto.get_show("frame.time_relative"))
        frame_len = frame_proto.get_int("frame.len", base=10)
        cap_len = frame_proto.get_int("frame.cap_len", base=10)
        protocols_str = frame_proto.get_show("frame.protocols")

    if geninfo_proto is not None:
        if frame_number is None:
            frame_number = geninfo_proto.get_int("num", base=10)
        if time_epoch is None:
            time_epoch = safe_float(geninfo_proto.get_show("timestamp"))
        if frame_len is None:
            frame_len = geninfo_proto.get_int("len", base=10)
        if cap_len is None:
            cap_len = geninfo_proto.get_int("caplen", base=10)

    if frame_number is None or frame_number < 1:
        frame_number = fallback_index

    return PdmlPacket(
        frame_number=frame_number,
        time_epoch=time_epoch,
        time_relative=time_relative,
        frame_len=frame_len,
        cap_len=cap_len,
        protocols_str=protocols_str,
        outer_protos=outer_protos,
        quoted_protos=quoted_protos,
    )


def iter_pdml_packets(stream: BinaryIO) -> Iterator[PdmlPacket]:
    """Stream-parse PDML XML from a binary file-like object into PdmlPacket instances."""
    index = 0
    for event, elem in ET.iterparse(stream, events=("end",)):
        if elem.tag == "packet":
            index += 1
            yield _packet_from_element(elem, fallback_index=index)
            elem.clear()


def parse_pdml_bytes(data: bytes) -> list[PdmlPacket]:
    """Parse PDML XML bytes into a list of PdmlPacket objects."""
    return list(iter_pdml_packets(io.BytesIO(data)))


def parse_pdml_file(path: Path) -> list[PdmlPacket]:
    """Parse an existing PDML XML file into a list of PdmlPacket objects."""
    with path.open("rb") as fh:
        return list(iter_pdml_packets(fh))


def load_packets_from_input(
    input_path: Path,
    tshark_bin: str = "tshark",
) -> list[PdmlPacket]:
    """Load PdmlPacket list from either a capture file (via TShark PDML) or a .pdml/.xml file."""
    if not input_path.exists():
        raise FileNotFoundError(f"Input file not found: {input_path}")
    if not input_path.is_file():
        raise ValueError(f"Input path is not a regular file: {input_path}")

    suffix = input_path.suffix.lower()
    if suffix in (".pdml", ".xml"):
        return parse_pdml_file(input_path)

    resolved_tshark = shutil.which(tshark_bin)
    if resolved_tshark is None:
        raise TSharkError(
            f"TShark executable '{tshark_bin}' not found in PATH. "
            "Install Wireshark/TShark and run 'python -m wsproject doctor'."
        )

    argv = build_tshark_pdml_argv(input_path, tshark_bin=resolved_tshark)
    proc = subprocess.run(
        argv,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        stderr_text = proc.stderr.decode("utf-8", errors="replace").strip()
        raise TSharkError(
            f"TShark failed with exit code {proc.returncode} on {input_path}: {stderr_text}"
        )
    if not proc.stdout.strip():
        return []
    return parse_pdml_bytes(proc.stdout)
