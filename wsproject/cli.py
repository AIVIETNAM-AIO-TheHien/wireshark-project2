"""Command-line interface for wsproject."""

from __future__ import annotations

import argparse
import csv
import json
import re
import sys
import zipfile
from pathlib import Path
from typing import Any, Sequence

from .capture import capture_dns, capture_trace
from .dns_analyzer import analyze_dns_file
from .doctor import format_doctor_report, run_doctor
from .smtp_analyzer import analyze_smtp_file
from .trace_analyzer import analyze_trace_file
from .tshark import load_packets_from_input
from .utils import ensure_not_exists, sha256_file

_IDS_RE = re.compile(r"^\d+_\d+(?:_\d+)?$")
_IMG_PREFIX_RE = re.compile(r"^(0[1-9]|1[0-3])(?:\D|$)")
_IMG_EXTS = frozenset({".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp"})


def _check_csv(path: Path, req_cols: Sequence[str], exp_rows: int | None, errors: list[str]) -> None:
    if not path.is_file():
        errors.append(f"missing CSV: {path}")
        return
    try:
        with path.open("r", encoding="utf-8", newline="") as fh:
            reader = csv.DictReader(fh)
            missing = [c for c in req_cols if c not in (reader.fieldnames or ())]
            if missing:
                errors.append(f"{path.name}: missing columns {', '.join(missing)}")
                return
            rows = sum(1 for _ in reader)
    except OSError as exc:
        errors.append(f"{path.name}: {exc}")
        return
    if exp_rows is not None and rows != exp_rows:
        errors.append(f"{path.name}: expected {exp_rows} row(s), got {rows}")


def verify_outputs(out_dir: Path, images_dir: Path | None = None) -> list[str]:
    """Verify SMTP/DNS/Trace analyses, hashes, evidence frames, CSVs, and optional images."""
    errors: list[str] = []
    frame_cache: dict[Path, set[int]] = {}
    loaded: dict[str, dict[str, Any]] = {}

    for kind in ("smtp", "dns", "trace"):
        jp = out_dir / kind / f"{kind}_analysis.json"
        if not jp.is_file():
            errors.append(f"missing {jp}")
            continue
        try:
            data = json.loads(jp.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            errors.append(f"{jp.name}: invalid JSON: {exc}")
            continue
        if not isinstance(data, dict) or data.get("analyzer") != kind:
            errors.append(f"{jp.name}: unexpected analyzer metadata")
            continue
        loaded[kind] = data

        in_file, exp_sha = data.get("input_file"), data.get("input_sha256")
        in_path = Path(in_file) if in_file else None
        if not in_path or not exp_sha or not in_path.is_file():
            errors.append(f"{kind}: missing input capture or sha256 ({in_file})")
            continue
        if sha256_file(in_path) != exp_sha:
            errors.append(f"{kind}: input SHA-256 mismatch: {in_path}")
            continue

        key = in_path.resolve()
        if key not in frame_cache:
            try:
                frame_cache[key] = {p.frame_number for p in load_packets_from_input(in_path)}
            except Exception as exc:
                errors.append(f"{kind}: failed loading frames from {in_path}: {exc}")
                continue
        valid_frames = frame_cache[key]
        evidence = data.get("evidence")
        if not isinstance(evidence, list):
            errors.append(f"{kind}: missing evidence list")
            continue
        for entry in evidence:
            frames = entry.get("frames") if isinstance(entry, dict) else None
            if not isinstance(frames, list):
                errors.append(f"{kind}: malformed evidence entry")
                continue
            bad = [f for f in frames if not isinstance(f, int) or isinstance(f, bool) or f not in valid_frames]
            if bad:
                errors.append(f"{kind}: evidence frame(s) not in {in_path.name}: {bad}")

    comp = loaded.get("dns", {}).get("metrics", {}).get("three_exchanges", {}).get("comparison")
    _check_csv(out_dir / "dns" / "dns_traffic_comparison.csv",
               ("role", "transport", "query_frame", "first_to_answer_ms"),
               len(comp) if isinstance(comp, list) else None, errors)
    tr_m = loaded.get("trace", {}).get("metrics", {})
    udp_m, icmp_m = tr_m.get("udp"), tr_m.get("icmp")
    has_tr = isinstance(udp_m, dict) and isinstance(icmp_m, dict)
    _check_csv(out_dir / "trace" / "trace_probes.csv", ("mode", "probe_frame", "ip_ttl"),
               len(udp_m.get("probes", [])) + len(icmp_m.get("probes", [])) if has_tr else None, errors)
    _check_csv(out_dir / "trace" / "trace_hops.csv", ("mode", "hop_ttl", "probe_count"),
               len(udp_m.get("hops", [])) + len(icmp_m.get("hops", [])) if has_tr else None, errors)
    _check_csv(out_dir / "trace" / "trace_comparison.csv",
               ("mode", "observed_probe_count", "visible_hops_estimate", "terminal_event"),
               2, errors)

    if images_dir is not None:
        if not images_dir.is_dir():
            errors.append(f"images directory not found: {images_dir}")
        else:
            found = {
                m.group(1) for p in images_dir.iterdir()
                if p.is_file() and p.suffix.lower() in _IMG_EXTS and p.stat().st_size > 0
                and (m := _IMG_PREFIX_RE.match(p.stem))
            }
            missing = [f"{i:02d}" for i in range(1, 14) if f"{i:02d}" not in found]
            if missing:
                errors.append(f"missing marked images (01-13): {', '.join(missing)}")
    return errors


def package_submission(out_dir: Path, ids: str, pdf_path: Path) -> Path:
    """Create a non-overwriting submission zip from only the two named pcapng files and PDF."""
    if not _IDS_RE.match(ids):
        raise ValueError("--ids must be two or three numeric IDs joined by '_' (e.g. 22120001_22120002)")
    if pdf_path.suffix.lower() != ".pdf":
        raise ValueError(f"--pdf must be a .pdf file: {pdf_path}")
    if not pdf_path.is_file():
        raise FileNotFoundError(f"PDF not found: {pdf_path}")
    dns_pcap, trace_pcap = out_dir / "dns_udp_tcp.pcapng", out_dir / "traceroute.pcapng"
    for req in (dns_pcap, trace_pcap):
        if not req.is_file():
            raise FileNotFoundError(f"required capture not found: {req}")
    zip_path = out_dir / f"{ids}.zip"
    ensure_not_exists([zip_path])
    with zipfile.ZipFile(zip_path, "x", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.write(dns_pcap, f"{ids}/Package/dns_udp_tcp.pcapng")
        zf.write(trace_pcap, f"{ids}/Package/traceroute.pcapng")
        zf.write(pdf_path, f"{ids}/{ids}.pdf")
    return zip_path


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="wsproject", description="Educational Wireshark lab CLI.")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("doctor")

    cap_sub = sub.add_parser("capture").add_subparsers(dest="capture_kind", required=True)
    for kind in ("dns", "trace"):
        pk = cap_sub.add_parser(kind)
        pk.add_argument("--out", required=True, type=Path)
        pk.add_argument("--interface", default=None)
        if kind == "trace":
            pk.add_argument("--no-sudo", action="store_true")

    p_an = sub.add_parser("analyze")
    p_an.add_argument("mode", choices=("smtp", "dns", "trace", "all"))
    for opt in ("--smtp", "--dns", "--trace"):
        p_an.add_argument(opt, type=Path, default=None)
    p_an.add_argument("--out", required=True, type=Path)
    p_an.add_argument("--query-name", default=None)
    p_an.add_argument("--target", default=None)

    p_ver = sub.add_parser("verify")
    p_ver.add_argument("--out", required=True, type=Path)
    p_ver.add_argument("--images", type=Path, default=None)

    p_pkg = sub.add_parser("package")
    p_pkg.add_argument("--out", required=True, type=Path)
    p_pkg.add_argument("--ids", required=True)
    p_pkg.add_argument("--pdf", required=True, type=Path)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "doctor":
            print(format_doctor_report(run_doctor()))
        elif args.command == "capture":
            res = (
                capture_dns(args.out, interface=args.interface)
                if args.capture_kind == "dns"
                else capture_trace(args.out, interface=args.interface, use_sudo_for_icmp=not args.no_sudo)
            )
            print(f"capture {args.capture_kind}: {res['files']['pcapng']['path']}")
        elif args.command == "analyze":
            want = ("smtp", "dns", "trace") if args.mode == "all" else (args.mode,)
            for kind in want:
                if getattr(args, kind) is None:
                    raise ValueError(f"--{kind} is required for 'analyze {args.mode}'")
            if "smtp" in want:
                print(f"smtp: {analyze_smtp_file(args.smtp, args.out)['artifacts']['json']['path']}")
            if "dns" in want:
                print(f"dns: {analyze_dns_file(args.dns, args.out, query_name=args.query_name)['artifacts']['json']['path']}")
            if "trace" in want:
                print(f"trace: {analyze_trace_file(args.trace, args.out, target_ip=args.target)['artifacts']['json']['path']}")
        elif args.command == "verify":
            errors = verify_outputs(args.out, images_dir=args.images)
            if errors:
                for err in errors:
                    print(f"error: {err}", file=sys.stderr)
                return 1
            print("verify: OK")
        elif args.command == "package":
            print(f"package: {package_submission(args.out, args.ids, args.pdf)}")
        return 0
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
