"""Deterministic I/O, hashing, path safety, and evidence helpers."""

from __future__ import annotations

import csv
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format with Z suffix."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_bytes(data: bytes) -> str:
    """Return lowercase hexadecimal SHA-256 digest for bytes."""
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path, chunk_size: int = 1024 * 1024) -> str:
    """Return lowercase hexadecimal SHA-256 digest for a file."""
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(chunk_size)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def ensure_dir(path: Path) -> Path:
    """Create directory (and parents) if missing, returning the Path."""
    path.mkdir(parents=True, exist_ok=True)
    return path


def ensure_not_exists(paths: Iterable[Path]) -> None:
    """Raise FileExistsError if any path already exists (prevents overwriting captures)."""
    existing = [str(p) for p in paths if p.exists()]
    if existing:
        joined = ", ".join(existing)
        raise FileExistsError(
            f"Refusing to overwrite existing file(s): {joined}. "
            "Use a fresh --out directory or move existing files first."
        )


def canonical_json_dumps(data: Any) -> str:
    """Serialize data deterministically with sorted keys and LF trailing newline."""
    return json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def write_json(path: Path, data: Any) -> str:
    """Write deterministic UTF-8 JSON and return its SHA-256 digest."""
    ensure_dir(path.parent)
    encoded = canonical_json_dumps(data).encode("utf-8")
    path.write_bytes(encoded)
    return sha256_bytes(encoded)


def write_csv(
    path: Path,
    fieldnames: Sequence[str],
    rows: Iterable[Mapping[str, Any]],
) -> tuple[int, str]:
    """Write deterministic UTF-8 CSV with LF line endings.

    Returns (row_count, sha256_hex).
    """
    ensure_dir(path.parent)
    row_count = 0
    lines: list[str] = []

    class _ListWriter:
        def write(self, s: str) -> int:
            lines.append(s)
            return len(s)

    writer = csv.DictWriter(
        _ListWriter(),  # type: ignore[arg-type]
        fieldnames=list(fieldnames),
        extrasaction="ignore",
        lineterminator="\n",
    )
    writer.writeheader()
    for row in rows:
        normalized: dict[str, Any] = {}
        for key in fieldnames:
            val = row.get(key, "")
            if val is None:
                normalized[key] = ""
            elif isinstance(val, bool):
                normalized[key] = "true" if val else "false"
            elif isinstance(val, (list, tuple)):
                normalized[key] = ";".join(str(x) for x in val)
            elif isinstance(val, dict):
                normalized[key] = json.dumps(val, sort_keys=True, ensure_ascii=False)
            else:
                normalized[key] = val
        writer.writerow(normalized)
        row_count += 1

    encoded = "".join(lines).encode("utf-8")
    path.write_bytes(encoded)
    return row_count, sha256_bytes(encoded)


def validate_one_based_frames(frames: Iterable[int]) -> list[int]:
    """Return sorted unique positive 1-based frame numbers; raise ValueError if <= 0."""
    unique: set[int] = set()
    for frame in frames:
        if not isinstance(frame, int) or isinstance(frame, bool) or frame < 1:
            raise ValueError(f"Frame numbers must be positive 1-based integers, got {frame!r}")
        unique.add(frame)
    return sorted(unique)


def make_evidence(
    claim: str,
    frames: Iterable[int],
    details: str = "",
    status: str = "observed",
) -> dict[str, Any]:
    """Construct a structured evidence reference bound to 1-based frame numbers."""
    frame_list = validate_one_based_frames(frames)
    entry: dict[str, Any] = {
        "claim": claim,
        "frames": frame_list,
        "status": status,
    }
    if details:
        entry["details"] = details
    return entry


def safe_float(value: Any) -> float | None:
    """Parse float or return None."""
    if value is None or value == "":
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def safe_int(value: Any, base: int = 0) -> int | None:
    """Parse integer (supporting 0x hex when base=0) or return None."""
    if value is None or value == "":
        return None
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    text = str(value).strip()
    if not text:
        return None
    try:
        return int(text, base)
    except ValueError:
        try:
            return int(text, 10)
        except ValueError:
            return None


def hex_to_bytes(hex_str: str | None) -> bytes:
    """Convert PDML hex string (optionally colon/space separated) to bytes."""
    if not hex_str:
        return b""
    cleaned = "".join(hex_str.replace(":", "").split())
    if not cleaned or len(cleaned) % 2 != 0:
        return b""
    try:
        return bytes.fromhex(cleaned)
    except ValueError:
        return b""
