"""Safe capture automation for DNS (interactive BIND nslookup) and Traceroute (UDP + ICMP)."""

from __future__ import annotations

import ipaddress
import os
import re
import select
import shutil
import signal
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Sequence

from . import SCHEMA_VERSION
from .utils import ensure_dir, ensure_not_exists, sha256_file, utc_now_iso, write_json

try:
    import pty as _pty
except ImportError:  # pragma: no cover - Windows
    _pty = None  # type: ignore[assignment]


DEFAULT_DNS_RESOLVER = "8.8.8.8"
DEFAULT_DNS_QUERY_NAME = "tuoitre.vn"
DEFAULT_ROOT_HOST = "a.root-servers.net"
DEFAULT_TRACE_TARGET = "8.8.8.8"
DEFAULT_TRACE_UDP_PORT = 53


class CaptureError(RuntimeError):
    """Raised when capture preconditions, dumpcap, or workload execution fail."""


@dataclass
class DumpcapResult:
    """Summary of a completed dumpcap capture session."""

    pcap_path: Path
    argv: list[str]
    started_utc: str
    stopped_utc: str
    returncode: int | None
    size_bytes: int
    sha256: str
    stderr_lines: list[str] = field(default_factory=list)


def build_dumpcap_argv(
    pcap_path: Path,
    dumpcap_bin: str = "dumpcap",
    interface: str | None = None,
) -> list[str]:
    """Build safe argv for dumpcap in pcapng format with NO capture filter."""
    argv = [dumpcap_bin]
    if interface:
        argv.extend(["-i", interface])
    argv.extend(["-n", "-w", str(pcap_path)])
    return argv


class DumpcapSession:
    """Context-managed dumpcap process with readiness check and clean flush/shutdown."""

    def __init__(
        self,
        pcap_path: Path,
        dumpcap_bin: str = "dumpcap",
        interface: str | None = None,
        ready_timeout: float = 10.0,
        settle_seconds: float = 1.5,
        stop_timeout: float = 10.0,
    ) -> None:
        self.pcap_path = pcap_path
        self.dumpcap_bin = dumpcap_bin
        self.interface = interface
        self.ready_timeout = ready_timeout
        self.settle_seconds = settle_seconds
        self.stop_timeout = stop_timeout
        self.argv: list[str] = []
        self._proc: subprocess.Popen[bytes] | None = None
        self._stderr_lines: list[str] = []
        self._stderr_thread: threading.Thread | None = None
        self._ready_event = threading.Event()
        self.started_utc: str = ""
        self.stopped_utc: str = ""
        self.result: DumpcapResult | None = None

    def _drain_stderr(self, pipe: Any) -> None:
        try:
            for raw_line in iter(pipe.readline, b""):
                line = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
                self._stderr_lines.append(line)
                lower = line.lower()
                if "capturing on" in lower or "file:" in lower:
                    self._ready_event.set()
        finally:
            try:
                pipe.close()
            except OSError:
                pass

    def start(self) -> None:
        ensure_not_exists([self.pcap_path])
        ensure_dir(self.pcap_path.parent)

        resolved = shutil.which(self.dumpcap_bin)
        if resolved is None:
            raise CaptureError(
                f"dumpcap executable '{self.dumpcap_bin}' not found in PATH. "
                "Install Wireshark/dumpcap and run 'python -m wsproject doctor'."
            )

        self.argv = build_dumpcap_argv(
            self.pcap_path,
            dumpcap_bin=resolved,
            interface=self.interface,
        )
        popen_kwargs: dict[str, Any] = {
            "stdin": subprocess.DEVNULL,
            "stdout": subprocess.DEVNULL,
            "stderr": subprocess.PIPE,
        }
        if os.name == "nt":
            popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)

        self.started_utc = utc_now_iso()
        self._proc = subprocess.Popen(self.argv, **popen_kwargs)
        assert self._proc.stderr is not None
        self._stderr_thread = threading.Thread(
            target=self._drain_stderr,
            args=(self._proc.stderr,),
            daemon=True,
        )
        self._stderr_thread.start()

        deadline = time.monotonic() + self.ready_timeout
        while time.monotonic() < deadline:
            if self._proc.poll() is not None:
                self._join_stderr()
                err_msg = "; ".join(self._stderr_lines) or "no stderr output"
                raise CaptureError(
                    f"dumpcap exited prematurely (rc={self._proc.returncode}): {err_msg}"
                )
            if self._ready_event.is_set() or self.pcap_path.exists():
                # Brief grace period so pcapng header & capture loop are active.
                time.sleep(0.3)
                return
            time.sleep(0.05)

        if self._proc.poll() is not None:
            self._join_stderr()
            raise CaptureError(
                f"dumpcap exited before ready (rc={self._proc.returncode}): "
                + "; ".join(self._stderr_lines)
            )

    def _join_stderr(self) -> None:
        if self._stderr_thread is not None:
            self._stderr_thread.join(timeout=2.0)

    def stop(self) -> DumpcapResult:
        if self._proc is None:
            raise CaptureError("dumpcap was not started")

        if self.settle_seconds > 0 and self._proc.poll() is None:
            time.sleep(self.settle_seconds)

        if self._proc.poll() is None:
            try:
                if os.name == "nt":
                    ctrl_break = getattr(signal, "CTRL_BREAK_EVENT", None)
                    if ctrl_break is not None:
                        self._proc.send_signal(ctrl_break)
                    else:
                        self._proc.terminate()
                else:
                    self._proc.send_signal(signal.SIGINT)
            except OSError:
                self._proc.terminate()

            try:
                self._proc.wait(timeout=self.stop_timeout)
            except subprocess.TimeoutExpired:
                self._proc.terminate()
                try:
                    self._proc.wait(timeout=5.0)
                except subprocess.TimeoutExpired:
                    self._proc.kill()
                    self._proc.wait(timeout=5.0)

        self._join_stderr()
        self.stopped_utc = utc_now_iso()

        if not self.pcap_path.exists():
            raise CaptureError(
                f"dumpcap stopped (rc={self._proc.returncode}) without creating {self.pcap_path}. "
                f"stderr: {'; '.join(self._stderr_lines)}"
            )

        size_bytes = self.pcap_path.stat().st_size
        if size_bytes == 0:
            raise CaptureError(
                f"Capture file {self.pcap_path} is empty (0 bytes). "
                "Check capture permissions (e.g. wireshark group / dumpcap capabilities)."
            )

        self.result = DumpcapResult(
            pcap_path=self.pcap_path,
            argv=list(self.argv),
            started_utc=self.started_utc,
            stopped_utc=self.stopped_utc,
            returncode=self._proc.returncode,
            size_bytes=size_bytes,
            sha256=sha256_file(self.pcap_path),
            stderr_lines=list(self._stderr_lines),
        )
        return self.result

    def __enter__(self) -> DumpcapSession:
        self.start()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self._proc is not None and self.result is None:
            try:
                self.stop()
            except CaptureError:
                if exc is None:
                    raise


def build_dns_nslookup_plan(
    resolver: str = DEFAULT_DNS_RESOLVER,
    query_name: str = DEFAULT_DNS_QUERY_NAME,
    root_host: str = DEFAULT_ROOT_HOST,
) -> tuple[list[str], list[str]]:
    """Return (pre_root_commands, post_root_commands) for the single interactive nslookup session.

    Between the two lists, the caller inspects the interactive output for `root_host`,
    extracts the observed IPv4 address, and sends `server <observed_root_ip>`.
    """
    pre_root = [
        f"server {resolver}",
        query_name,
        "set vc",
        query_name,
        "set novc",
        "set type=ns",
        ".",
        "set type=a",
        root_host,
    ]
    post_root = [
        query_name,
        "set debug",
        query_name,
        "exit",
    ]
    return pre_root, post_root


_IPV4_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")


def _is_valid_ipv4(text: str) -> bool:
    try:
        ipaddress.IPv4Address(text)
        return True
    except ipaddress.AddressValueError:
        return False


def extract_observed_ipv4_from_nslookup_block(
    output_block: str,
    expected_name: str = DEFAULT_ROOT_HOST,
) -> str:
    """Extract the observed IPv4 answer address from an interactive BIND nslookup response.

    Carefully ignores the `Server:` / `Address: <resolver>#53` header block and IPv6
    addresses, returning the first valid IPv4 address reported in the answer section.
    """
    lines = output_block.splitlines()
    expected_lower = expected_name.rstrip(".").lower()
    in_answer_section = False
    saw_expected_name = False

    # Pass 1: Prefer Address line immediately associated with `Name: <expected_name>`.
    for raw_line in lines:
        line = raw_line.strip()
        if not line:
            continue
        lower = line.lower()

        if lower.startswith("server:"):
            in_answer_section = False
            continue
        if lower.startswith("non-authoritative answer:") or lower.startswith("authoritative answers"):
            in_answer_section = True
            continue
        if lower.startswith("name:"):
            in_answer_section = True
            name_val = line.split(":", 1)[1].strip().rstrip(".").lower()
            saw_expected_name = name_val == expected_lower
            continue
        if lower.startswith("address:") or lower.startswith("addresses:"):
            # Skip resolver header lines like `Address: 8.8.8.8#53`
            if "#" in line:
                continue
            if saw_expected_name or in_answer_section:
                for match in _IPV4_RE.finditer(line):
                    candidate = match.group(1)
                    if _is_valid_ipv4(candidate):
                        return candidate
        elif in_answer_section and saw_expected_name:
            # Handle indented continuation lines under `Addresses:`
            if "#" not in line:
                for match in _IPV4_RE.finditer(line):
                    candidate = match.group(1)
                    if _is_valid_ipv4(candidate):
                        return candidate

    # Pass 2: Handle debug / verbose BIND output (`a.root-servers.net internet address = ...`).
    for raw_line in lines:
        line = raw_line.strip()
        lower = line.lower()
        if expected_lower in lower and "internet address" in lower and "#" not in line:
            for match in _IPV4_RE.finditer(line):
                candidate = match.group(1)
                if _is_valid_ipv4(candidate):
                    return candidate

    raise CaptureError(
        f"Could not extract an observed IPv4 address for '{expected_name}' from nslookup output:\n"
        f"{output_block.strip()}"
    )


def detect_nslookup_legacy_udp_args(nslookup_bin: str) -> tuple[list[str], str]:
    """Probe locally (without network queries) whether nslookup accepts `-noedns`.

    Standard BIND 9 nslookup sends 512-byte legacy UDP queries (no EDNS0 OPT RR) by
    default. If a build supports `-noedns`, passing it explicitly enforces legacy 512-byte
    UDP without breaking older builds that reject the flag.
    """
    try:
        proc = subprocess.run(
            [nslookup_bin, "-noedns"],
            input=b"exit\n",
            capture_output=True,
            timeout=5.0,
            check=False,
        )
        combined = (proc.stdout + proc.stderr).decode("utf-8", errors="replace").lower()
        if proc.returncode == 0 and not any(
            err in combined for err in ("invalid option", "unrecognized", "unknown option", "usage:")
        ):
            return ["-noedns"], "explicit_noedns_flag_512B_legacy_udp"
    except (OSError, subprocess.SubprocessError):
        pass
    return [], "default_bind_nslookup_512B_legacy_udp"


def _buffer_ends_with_prompt(text: str) -> bool:
    """Return True if interactive nslookup output ends at a `> ` prompt."""
    stripped = text.rstrip("\r")
    if stripped.endswith("> ") or stripped.endswith("\n>"):
        return True
    last_line = stripped.rsplit("\n", 1)[-1]
    return last_line.strip() == ">"


class InteractiveNslookupSession:
    """Drives ONE interactive BIND nslookup session via PTY (with pipe fallback) and preserves transcript."""

    def __init__(
        self,
        argv: Sequence[str],
        command_timeout: float = 20.0,
    ) -> None:
        self.argv = list(argv)
        self.command_timeout = command_timeout
        self._proc: subprocess.Popen[bytes] | None = None
        self._master_fd: int | None = None
        self._use_pty = _pty is not None and os.name == "posix"
        self.transcript_chunks: list[str] = []

    def start(self) -> str:
        if self._use_pty and _pty is not None:
            master_fd, slave_fd = _pty.openpty()
            self._master_fd = master_fd
            try:
                self._proc = subprocess.Popen(
                    self.argv,
                    stdin=slave_fd,
                    stdout=slave_fd,
                    stderr=slave_fd,
                    close_fds=True,
                )
            finally:
                os.close(slave_fd)
        else:
            self._proc = subprocess.Popen(
                self.argv,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
            )
        banner = self._read_until_prompt(timeout=self.command_timeout)
        return banner

    def _read_chunk(self, timeout: float) -> bytes:
        if self._use_pty and self._master_fd is not None:
            ready, _, _ = select.select([self._master_fd], [], [], timeout)
            if not ready:
                return b""
            try:
                return os.read(self._master_fd, 4096)
            except OSError:
                return b""
        assert self._proc is not None and self._proc.stdout is not None
        # Fallback non-PTY read using a single byte / small read
        return self._proc.stdout.read(1)

    def _read_until_prompt(self, timeout: float) -> str:
        buf = ""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            remaining = max(0.05, min(0.25, deadline - time.monotonic()))
            chunk = self._read_chunk(remaining)
            if chunk:
                decoded = chunk.decode("utf-8", errors="replace")
                buf += decoded
                self.transcript_chunks.append(decoded)
                if _buffer_ends_with_prompt(buf):
                    return buf
            elif self._proc is not None and self._proc.poll() is not None:
                return buf
        raise CaptureError(
            f"Timed out after {timeout}s waiting for nslookup prompt. Partial output:\n{buf}"
        )

    def send_command(self, command: str, expect_exit: bool = False) -> str:
        if self._proc is None:
            raise CaptureError("Interactive nslookup session not started")
        payload = (command + "\n").encode("utf-8")
        if self._use_pty and self._master_fd is not None:
            os.write(self._master_fd, payload)
        else:
            assert self._proc.stdin is not None
            self.transcript_chunks.append(command + "\n")
            self._proc.stdin.write(payload)
            self._proc.stdin.flush()

        if expect_exit:
            tail = self._drain_to_exit(timeout=self.command_timeout)
            return tail
        return self._read_until_prompt(timeout=self.command_timeout)

    def _drain_to_exit(self, timeout: float) -> str:
        buf = ""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            remaining = max(0.05, min(0.25, deadline - time.monotonic()))
            chunk = self._read_chunk(remaining)
            if chunk:
                decoded = chunk.decode("utf-8", errors="replace")
                buf += decoded
                self.transcript_chunks.append(decoded)
            if self._proc is not None and self._proc.poll() is not None:
                # Drain any residual bytes after process exits
                for _ in range(5):
                    extra = self._read_chunk(0.05)
                    if not extra:
                        break
                    decoded = extra.decode("utf-8", errors="replace")
                    buf += decoded
                    self.transcript_chunks.append(decoded)
                return buf
        return buf

    def close(self) -> int | None:
        rc: int | None = None
        if self._proc is not None:
            if self._proc.poll() is None:
                self._proc.terminate()
                try:
                    self._proc.wait(timeout=5.0)
                except subprocess.TimeoutExpired:
                    self._proc.kill()
                    self._proc.wait(timeout=5.0)
            rc = self._proc.returncode
        if self._master_fd is not None:
            try:
                os.close(self._master_fd)
            except OSError:
                pass
            self._master_fd = None
        return rc

    @property
    def full_transcript(self) -> str:
        return "".join(self.transcript_chunks)


def run_interactive_dns_script(
    session: Any,
    resolver: str = DEFAULT_DNS_RESOLVER,
    query_name: str = DEFAULT_DNS_QUERY_NAME,
    root_host: str = DEFAULT_ROOT_HOST,
) -> dict[str, Any]:
    """Execute the complete DNS lab interactive sequence inside ONE nslookup session.

    Returns a dictionary containing executed commands, observed root IP, per-step output,
    and full preserved transcript.
    """
    pre_root, post_root = build_dns_nslookup_plan(
        resolver=resolver,
        query_name=query_name,
        root_host=root_host,
    )
    steps: list[dict[str, Any]] = []

    banner = session.start()
    steps.append({"step": 0, "command": "<start>", "output": banner})

    root_lookup_output = ""
    step_num = 0
    for cmd in pre_root:
        step_num += 1
        out = session.send_command(cmd, expect_exit=False)
        steps.append({"step": step_num, "command": cmd, "output": out})
        if cmd == root_host:
            root_lookup_output = out

    observed_root_ip = extract_observed_ipv4_from_nslookup_block(
        root_lookup_output,
        expected_name=root_host,
    )

    step_num += 1
    select_root_cmd = f"server {observed_root_ip}"
    select_root_out = session.send_command(select_root_cmd, expect_exit=False)
    steps.append({"step": step_num, "command": select_root_cmd, "output": select_root_out})

    for cmd in post_root:
        step_num += 1
        is_exit = cmd.strip().lower() == "exit"
        out = session.send_command(cmd, expect_exit=is_exit)
        steps.append({"step": step_num, "command": cmd, "output": out})

    returncode = session.close()
    commands_executed = [s["command"] for s in steps if s["command"] != "<start>"]
    return {
        "resolver": resolver,
        "query_name": query_name,
        "root_host": root_host,
        "observed_root_ip": observed_root_ip,
        "commands_executed": commands_executed,
        "steps": steps,
        "returncode": returncode,
        "transcript": session.full_transcript,
    }


def capture_dns(
    out_dir: Path,
    interface: str | None = None,
    resolver: str = DEFAULT_DNS_RESOLVER,
    query_name: str = DEFAULT_DNS_QUERY_NAME,
    root_host: str = DEFAULT_ROOT_HOST,
    dumpcap_bin: str = "dumpcap",
    nslookup_bin: str = "nslookup",
    settle_seconds: float = 1.5,
    command_timeout: float = 20.0,
) -> dict[str, Any]:
    """Capture the single interactive BIND nslookup session into dns_udp_tcp.pcapng."""
    ensure_dir(out_dir)
    pcap_path = out_dir / "dns_udp_tcp.pcapng"
    transcript_path = out_dir / "dns_nslookup_transcript.txt"
    manifest_path = out_dir / "dns_capture_manifest.json"
    ensure_not_exists([pcap_path, transcript_path, manifest_path])

    resolved_nslookup = shutil.which(nslookup_bin)
    if resolved_nslookup is None:
        raise CaptureError(
            f"nslookup executable '{nslookup_bin}' not found in PATH. "
            "Install BIND dnsutils/bind-utils and run 'python -m wsproject doctor'."
        )

    legacy_args, legacy_mode = detect_nslookup_legacy_udp_args(resolved_nslookup)
    nslookup_argv = [resolved_nslookup, *legacy_args]

    started_utc = utc_now_iso()
    with DumpcapSession(
        pcap_path=pcap_path,
        dumpcap_bin=dumpcap_bin,
        interface=interface,
        settle_seconds=settle_seconds,
    ) as cap:
        session = InteractiveNslookupSession(
            argv=nslookup_argv,
            command_timeout=command_timeout,
        )
        try:
            run_info = run_interactive_dns_script(
                session,
                resolver=resolver,
                query_name=query_name,
                root_host=root_host,
            )
        finally:
            session.close()
        dumpcap_res = cap.stop()

    transcript_bytes = run_info["transcript"].replace("\r\n", "\n").encode("utf-8")
    transcript_path.write_bytes(transcript_bytes)
    transcript_sha256 = sha256_file(transcript_path)

    manifest: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "capture_type": "dns",
        "started_utc": started_utc,
        "completed_utc": utc_now_iso(),
        "capture_filter": None,
        "dumpcap": {
            "argv": dumpcap_res.argv,
            "returncode": dumpcap_res.returncode,
            "started_utc": dumpcap_res.started_utc,
            "stopped_utc": dumpcap_res.stopped_utc,
            "stderr": dumpcap_res.stderr_lines,
        },
        "nslookup": {
            "argv": nslookup_argv,
            "legacy_udp_512_mode": legacy_mode,
            "resolver": resolver,
            "query_name": query_name,
            "root_host": root_host,
            "observed_root_ip": run_info["observed_root_ip"],
            "commands_executed": run_info["commands_executed"],
            "returncode": run_info["returncode"],
        },
        "files": {
            "pcapng": {
                "filename": pcap_path.name,
                "path": str(pcap_path),
                "size_bytes": dumpcap_res.size_bytes,
                "sha256": dumpcap_res.sha256,
            },
            "transcript": {
                "filename": transcript_path.name,
                "path": str(transcript_path),
                "size_bytes": len(transcript_bytes),
                "sha256": transcript_sha256,
            },
        },
    }
    write_json(manifest_path, manifest)
    return manifest


def build_trace_commands(
    target: str = DEFAULT_TRACE_TARGET,
    udp_port: int = DEFAULT_TRACE_UDP_PORT,
    traceroute_bin: str = "traceroute",
    sudo_bin: str = "sudo",
    use_sudo_for_icmp: bool = True,
) -> tuple[list[str], list[str]]:
    """Build exact safe argv lists for UDP port 53 and ICMP traceroute runs."""
    udp_argv = [traceroute_bin, "-n", "-p", str(udp_port), target]
    icmp_argv = [traceroute_bin, "-n", "-I", target]
    if use_sudo_for_icmp:
        icmp_argv = [sudo_bin, *icmp_argv]
    return udp_argv, icmp_argv


def _run_logged_command(
    argv: Sequence[str],
    log_path: Path,
    timeout: float = 180.0,
    runner: Callable[..., subprocess.CompletedProcess[bytes]] = subprocess.run,
) -> dict[str, Any]:
    started_utc = utc_now_iso()
    proc = runner(
        list(argv),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        timeout=timeout,
        check=False,
    )
    completed_utc = utc_now_iso()
    output_bytes = proc.stdout or b""
    log_path.write_bytes(output_bytes)
    return {
        "argv": list(argv),
        "started_utc": started_utc,
        "completed_utc": completed_utc,
        "returncode": proc.returncode,
        "log_file": {
            "filename": log_path.name,
            "path": str(log_path),
            "size_bytes": len(output_bytes),
            "sha256": sha256_file(log_path),
        },
    }


def capture_trace(
    out_dir: Path,
    interface: str | None = None,
    target: str = DEFAULT_TRACE_TARGET,
    udp_port: int = DEFAULT_TRACE_UDP_PORT,
    use_sudo_for_icmp: bool = True,
    dumpcap_bin: str = "dumpcap",
    traceroute_bin: str = "traceroute",
    sudo_bin: str = "sudo",
    settle_seconds: float = 1.5,
    command_timeout: float = 180.0,
) -> dict[str, Any]:
    """Capture UDP port 53 and ICMP traceroutes into one traceroute.pcapng with separate logs."""
    ensure_dir(out_dir)
    pcap_path = out_dir / "traceroute.pcapng"
    udp_log_path = out_dir / "traceroute_udp.log"
    icmp_log_path = out_dir / "traceroute_icmp.log"
    manifest_path = out_dir / "trace_capture_manifest.json"
    ensure_not_exists([pcap_path, udp_log_path, icmp_log_path, manifest_path])

    resolved_traceroute = shutil.which(traceroute_bin)
    if resolved_traceroute is None:
        raise CaptureError(
            f"traceroute executable '{traceroute_bin}' not found in PATH. "
            "Install traceroute and run 'python -m wsproject doctor'."
        )

    resolved_sudo = sudo_bin
    if use_sudo_for_icmp:
        found_sudo = shutil.which(sudo_bin)
        if found_sudo is None:
            raise CaptureError(
                f"sudo executable '{sudo_bin}' not found in PATH. "
                "Run with --no-sudo if already running with ICMP privileges."
            )
        resolved_sudo = found_sudo
        # Pre-authenticate sudo before opening dumpcap so prompts do not stall capture.
        if sys.stdin is not None and sys.stdin.isatty():
            subprocess.run([resolved_sudo, "-v"], check=False)

    udp_argv, icmp_argv = build_trace_commands(
        target=target,
        udp_port=udp_port,
        traceroute_bin=resolved_traceroute,
        sudo_bin=resolved_sudo,
        use_sudo_for_icmp=use_sudo_for_icmp,
    )

    started_utc = utc_now_iso()
    with DumpcapSession(
        pcap_path=pcap_path,
        dumpcap_bin=dumpcap_bin,
        interface=interface,
        settle_seconds=settle_seconds,
    ) as cap:
        udp_info = _run_logged_command(udp_argv, udp_log_path, timeout=command_timeout)
        time.sleep(0.5)
        icmp_info = _run_logged_command(icmp_argv, icmp_log_path, timeout=command_timeout)
        dumpcap_res = cap.stop()

    manifest: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "capture_type": "trace",
        "started_utc": started_utc,
        "completed_utc": utc_now_iso(),
        "capture_filter": None,
        "target": target,
        "udp_port": udp_port,
        "dumpcap": {
            "argv": dumpcap_res.argv,
            "returncode": dumpcap_res.returncode,
            "started_utc": dumpcap_res.started_utc,
            "stopped_utc": dumpcap_res.stopped_utc,
            "stderr": dumpcap_res.stderr_lines,
        },
        "phases": {
            "udp": udp_info,
            "icmp": icmp_info,
        },
        "files": {
            "pcapng": {
                "filename": pcap_path.name,
                "path": str(pcap_path),
                "size_bytes": dumpcap_res.size_bytes,
                "sha256": dumpcap_res.sha256,
            },
            "udp_log": udp_info["log_file"],
            "icmp_log": icmp_info["log_file"],
        },
    }
    write_json(manifest_path, manifest)
    return manifest
