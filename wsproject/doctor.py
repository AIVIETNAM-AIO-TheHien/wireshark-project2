"""Environment diagnostics (`python -m wsproject doctor`) with zero network activity."""

from __future__ import annotations

import os
import platform
import shutil
import subprocess
import sys
from typing import Any

from . import SCHEMA_VERSION, __version__
from .capture import detect_nslookup_legacy_udp_args
from .tshark import TSHARK_PDML_PREFS


def _probe_tool(name: str, version_args: list[str]) -> dict[str, Any]:
    path = shutil.which(name)
    if path is None:
        return {
            "name": name,
            "available": False,
            "path": None,
            "version": None,
        }
    version_line: str | None = None
    try:
        proc = subprocess.run(
            [path, *version_args],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=5.0,
            check=False,
        )
        raw = (proc.stdout or proc.stderr or b"").decode("utf-8", errors="replace").strip()
        if raw:
            version_line = raw.splitlines()[0].strip()
    except (OSError, subprocess.SubprocessError) as exc:
        version_line = f"error probing version: {exc}"

    return {
        "name": name,
        "available": True,
        "path": path,
        "version": version_line,
    }


def run_doctor() -> dict[str, Any]:
    """Collect local environment diagnostics without making any network calls."""
    tshark_info = _probe_tool("tshark", ["--version"])
    dumpcap_info = _probe_tool("dumpcap", ["--version"])
    nslookup_info = _probe_tool("nslookup", ["-version"])
    traceroute_info = _probe_tool("traceroute", ["--version"])
    sudo_info = _probe_tool("sudo", ["--version"]) if os.name == "posix" else {
        "name": "sudo",
        "available": False,
        "path": None,
        "version": "not applicable on non-POSIX OS",
    }

    legacy_udp_mode: str | None = None
    if nslookup_info["available"] and nslookup_info["path"]:
        _, legacy_udp_mode = detect_nslookup_legacy_udp_args(nslookup_info["path"])
    nslookup_info["legacy_udp_512_mode"] = legacy_udp_mode

    try:
        import pty  # noqa: F401
        pty_supported = os.name == "posix"
    except ImportError:
        pty_supported = False

    python_ok = sys.version_info >= (3, 9)
    analysis_ready = python_ok and bool(tshark_info["available"])
    capture_dns_ready = bool(dumpcap_info["available"] and nslookup_info["available"])
    capture_trace_ready = bool(dumpcap_info["available"] and traceroute_info["available"])

    notes: list[str] = []
    if not tshark_info["available"]:
        notes.append("tshark is missing from PATH; 'analyze' requires TShark for pcap/pcapng input.")
    if not dumpcap_info["available"]:
        notes.append("dumpcap is missing from PATH; 'capture' commands require dumpcap.")
    if not pty_supported:
        notes.append("POSIX pty is unavailable on this OS; Linux/macOS terminal is recommended for interactive BIND nslookup capture.")
    if not traceroute_info["available"]:
        notes.append("traceroute is missing from PATH; 'capture trace' requires Linux/BSD traceroute.")

    return {
        "schema_version": SCHEMA_VERSION,
        "wsproject_version": __version__,
        "python": {
            "version": platform.python_version(),
            "executable": sys.executable,
            "supported": python_ok,
        },
        "platform": {
            "system": platform.system(),
            "release": platform.release(),
            "machine": platform.machine(),
            "pty_supported": pty_supported,
        },
        "tshark_pdml_preferences": list(TSHARK_PDML_PREFS),
        "tools": {
            "tshark": tshark_info,
            "dumpcap": dumpcap_info,
            "nslookup": nslookup_info,
            "traceroute": traceroute_info,
            "sudo": sudo_info,
        },
        "readiness": {
            "analysis": analysis_ready,
            "capture_dns": capture_dns_ready,
            "capture_trace": capture_trace_ready,
        },
        "notes": notes,
    }


def format_doctor_report(report: dict[str, Any]) -> str:
    """Render doctor diagnostics as concise human-readable text."""
    lines = [
        f"wsproject {report['wsproject_version']} doctor",
        f"  Python   : {report['python']['version']} ({'OK' if report['python']['supported'] else 'UNSUPPORTED'})",
        f"  Platform : {report['platform']['system']} {report['platform']['release']} ({report['platform']['machine']})",
        f"  PTY      : {'available' if report['platform']['pty_supported'] else 'unavailable'}",
        "Tools:",
    ]
    for tool_name in ("tshark", "dumpcap", "nslookup", "traceroute", "sudo"):
        info = report["tools"][tool_name]
        status = "OK" if info["available"] else "MISSING"
        ver = info.get("version") or "-"
        extra = ""
        if tool_name == "nslookup" and info.get("legacy_udp_512_mode"):
            extra = f" [512B UDP: {info['legacy_udp_512_mode']}]"
        lines.append(f"  {tool_name:<10}: {status:<7} {ver}{extra}")

    readiness = report["readiness"]
    lines.append("Readiness:")
    lines.append(f"  analyze       : {'READY' if readiness['analysis'] else 'NOT READY'}")
    lines.append(f"  capture dns   : {'READY' if readiness['capture_dns'] else 'NOT READY'}")
    lines.append(f"  capture trace : {'READY' if readiness['capture_trace'] else 'NOT READY'}")

    if report["notes"]:
        lines.append("Notes:")
        for note in report["notes"]:
            lines.append(f"  - {note}")
    return "\n".join(lines)
