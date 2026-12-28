"""Security utilities for untrusted memory dump handling and Demo JSON validation.

Enforces:
- Strict extension allowlist (.raw, .mem, .dmp) and double-extension checks.
- Content checks to prevent renamed JSON, plain-text, or synthetic fixture files
  from being treated as genuine RAM memory dumps.
- Path traversal protection and server-generated UUID storage filenames.
- Streaming SHA-256 hashing without loading entire dumps into RAM.
- Read-only file attributes to keep original forensic evidence unchanged.
- Never executes uploaded content.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import uuid
from pathlib import Path
from typing import IO

from werkzeug.utils import secure_filename

from backend.config import Config

DANGEROUS_EXTENSIONS = frozenset(
    {
        ".exe",
        ".dll",
        ".bat",
        ".cmd",
        ".ps1",
        ".vbs",
        ".js",
        ".msi",
        ".scr",
        ".com",
        ".pif",
        ".sh",
        ".py",
        ".php",
        ".jar",
    }
)

# Minimum plausible size for warning about truncated/non-full dumps (1 MB)
SMALL_DUMP_WARN_BYTES = 1 * 1024 * 1024
# Maximum size for uploaded Demo Mode synthetic JSON fixtures (2 MB)
MAX_DEMO_JSON_BYTES = 2 * 1024 * 1024

SYNTHETIC_TEXT_MARKERS = (
    b"DEMO_SYNTHETIC_MEMORY_DUMP",
    b"SYNTHETIC_TEST_FIXTURE",
    b"NOT_REAL_RAM",
    b"FAKE_MEMORY_DUMP",
)


class ValidationError(ValueError):
    """Raised when uploaded evidence or fixtures fail security validation."""


def sanitize_original_filename(raw_name: str) -> tuple[str, str]:
    """Validate and sanitize an uploaded memory dump filename."""
    if not raw_name or "\x00" in raw_name:
        raise ValidationError("Invalid or empty filename.")

    base_name = raw_name.replace("\\", "/").split("/")[-1]
    cleaned = secure_filename(base_name)
    if not cleaned:
        raise ValidationError("Filename contains no valid characters.")

    lower_parts = [p.lower() for p in cleaned.split(".")]
    if len(lower_parts) < 2:
        raise ValidationError(
            "File must have an allowed memory dump extension (.raw, .mem, .dmp)."
        )

    ext = "." + lower_parts[-1]
    if ext not in Config.ALLOWED_EXTENSIONS:
        allowed_str = ", ".join(sorted(Config.ALLOWED_EXTENSIONS))
        raise ValidationError(
            f"Unsupported file type '{ext}'. Allowed extensions: {allowed_str}."
        )

    for mid in lower_parts[1:-1]:
        if f".{mid}" in DANGEROUS_EXTENSIONS:
            raise ValidationError(
                f"Rejected suspicious double extension '.{mid}{ext}'."
            )

    return cleaned[:180], ext


def sanitize_json_fixture_filename(raw_name: str) -> str:
    """Validate a synthetic JSON fixture filename for Demo Mode."""
    if not raw_name or "\x00" in raw_name:
        raise ValidationError("Invalid or empty JSON fixture filename.")
    base_name = raw_name.replace("\\", "/").split("/")[-1]
    cleaned = secure_filename(base_name)
    if not cleaned or not cleaned.lower().endswith(".json"):
        raise ValidationError("Demo fixtures must be valid .json files.")
    return cleaned[:160]


def generate_investigation_id(prefix: str = "INV") -> str:
    """Create a human-readable unique investigation ID."""
    from datetime import datetime, timezone

    stamp = datetime.now(timezone.utc).strftime("%Y%m%d")
    suffix = uuid.uuid4().hex[:6].upper()
    return f"{prefix}-{stamp}-{suffix}"


def generate_storage_filename(ext: str) -> str:
    """Generate a non-predictable UUID filename for quarantined storage."""
    if ext not in Config.ALLOWED_EXTENSIONS:
        raise ValidationError("Disallowed extension for storage.")
    return f"ev_{uuid.uuid4().hex}{ext}.evidence"


def resolve_safe_path(base_dir: Path, filename: str) -> Path:
    """Ensure a resolved path stays strictly inside base_dir."""
    if not filename or "/" in filename or "\\" in filename or ".." in filename:
        raise ValidationError("Unsafe path detected.")
    base_resolved = base_dir.resolve()
    candidate = (base_resolved / filename).resolve()
    try:
        candidate.relative_to(base_resolved)
    except ValueError as exc:
        raise ValidationError("Path escapes allowed storage directory.") from exc
    return candidate


def _looks_like_text_or_json(sample: bytes) -> str | None:
    """Detect disguised JSON, XML/HTML, or plain-text synthetic fixture content."""
    if not sample:
        return None
    upper = sample.upper()
    for marker in SYNTHETIC_TEXT_MARKERS:
        if marker in upper:
            return "synthetic_marker"

    stripped = sample.lstrip(b"\xef\xbb\xbf \t\r\n")
    if not stripped:
        return None

    # Check printable ASCII/UTF-8 ratio (real RAM dumps are dense binary)
    printable = sum(1 for b in sample[:512] if b in (9, 10, 13) or 32 <= b <= 126)
    ratio = printable / max(1, len(sample[:512]))
    if ratio < 0.85:
        return None

    if stripped.startswith((b"{", b"[")):
        return "renamed_json"
    if stripped.lower().startswith((b"<!doctype", b"<html", b"<?xml")):
        return "renamed_markup"
    if len(sample) < 65536 and ratio > 0.94:
        return "plain_text"
    return None


def detect_header_hint(first_bytes: bytes) -> str:
    """Inspect magic bytes purely for informational metadata (never executed)."""
    if len(first_bytes) >= 8:
        if first_bytes.startswith(b"PAGEDU64"):
            return "Windows 64-bit Crash Dump (PAGEDU64 signature)"
        if first_bytes.startswith(b"PAGEDUMP"):
            return "Windows 32-bit Crash Dump (PAGEDUMP signature)"
        if first_bytes.startswith(b"MDMP"):
            return "Windows Minidump (MDMP signature)"
        if first_bytes.startswith(b"\x7fELF"):
            return "ELF Core/Memory Image signature"
        if first_bytes.startswith(b"LiME"):
            return "Linux Memory Extractor (LiME) signature"
        if first_bytes.startswith(b"MZ"):
            return "WARNING: Starts with PE/MZ executable header (not a typical full RAM dump)"
    if first_bytes and all(b == 0 for b in first_bytes[:64]):
        return "Leading null bytes (common for raw physical memory dumps)"
    return "Raw binary image (no standard crash-dump header signature detected)"


def save_stream_securely(
    stream: IO[bytes],
    dest_path: Path,
    max_bytes: int,
) -> dict:
    """Save uploaded memory dump stream securely while computing SHA-256 hash.

    Rejects empty files, size violations, and disguised JSON/text/synthetic files
    so synthetic fixtures can never masquerade as genuine RAM memory dumps.
    """
    hasher = hashlib.sha256()
    total_bytes = 0
    sample_bytes = b""

    dest_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(
        str(dest_path),
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0),
        0o600,
    )
    try:
        with os.fdopen(fd, "wb") as out_file:
            while True:
                chunk = stream.read(Config.STREAM_CHUNK_SIZE)
                if not chunk:
                    break
                total_bytes += len(chunk)
                if total_bytes > max_bytes:
                    raise ValidationError(
                        f"File exceeds maximum allowed size of {Config.MAX_UPLOAD_SIZE_MB} MB."
                    )
                if len(sample_bytes) < 2048:
                    need = 2048 - len(sample_bytes)
                    sample_bytes += chunk[:need]
                hasher.update(chunk)
                out_file.write(chunk)
    except Exception:
        try:
            dest_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise

    if total_bytes == 0:
        try:
            dest_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise ValidationError("Uploaded file is empty (0 bytes).")

    # Reject disguised JSON / synthetic text fixtures uploaded as real RAM dumps
    disguise = _looks_like_text_or_json(sample_bytes)
    if disguise is not None:
        try:
            dest_path.unlink(missing_ok=True)
        except OSError:
            pass
        if disguise == "renamed_json":
            raise ValidationError(
                "Rejected: This file contains JSON text renamed to a memory dump extension. "
                "Real forensic uploads require genuine binary RAM images (.raw, .mem, .dmp). "
                "To test with synthetic data, use the Demo Mode JSON Fixture uploader instead."
            )
        if disguise == "synthetic_marker":
            raise ValidationError(
                "Rejected: This file contains synthetic/demo fixture text markers and is NOT a genuine RAM dump. "
                "Use Demo Mode to load synthetic JSON fixtures safely."
            )
        if disguise == "renamed_markup":
            raise ValidationError(
                "Rejected: This file contains HTML/XML markup instead of a binary memory dump."
            )
        raise ValidationError(
            "Rejected: This file appears to be a plain-text file renamed as a memory dump. "
            "Upload a genuine binary .raw, .mem, or .dmp image (or use Demo Mode for synthetic JSON fixtures)."
        )

    # Mark evidence read-only to prevent accidental modification
    try:
        os.chmod(str(dest_path), stat.S_IREAD)
    except OSError:
        pass

    hint = detect_header_hint(sample_bytes[:64])
    warnings: list[str] = []
    if total_bytes < SMALL_DUMP_WARN_BYTES:
        warnings.append(
            f"Small file size ({format_bytes(total_bytes)}). Genuine Windows/Linux RAM dumps are typically hundreds of MB to several GB; Volatility 3 may be unable to detect a kernel layer."
        )

    return {
        "file_size": total_bytes,
        "sha256_hash": hasher.hexdigest(),
        "header_hint": hint,
        "warnings": warnings,
    }


def parse_and_validate_demo_json(raw_bytes: bytes) -> dict:
    """Safely parse and validate a synthetic Demo Mode JSON fixture."""
    if not raw_bytes:
        raise ValidationError("JSON fixture file is empty.")
    if len(raw_bytes) > MAX_DEMO_JSON_BYTES:
        raise ValidationError("Demo JSON fixture exceeds 2 MB limit.")
    try:
        data = json.loads(raw_bytes.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValidationError(f"Invalid JSON syntax in demo fixture: {exc}") from exc

    if not isinstance(data, dict):
        raise ValidationError("Demo fixture root must be a JSON object.")

    processes = data.get("processes", [])
    network = data.get("network_connections", [])
    dlls = data.get("dll_entries", [])
    malfind = data.get("malfind_hits", [])

    for key, val in (
        ("processes", processes),
        ("network_connections", network),
        ("dll_entries", dlls),
        ("malfind_hits", malfind),
    ):
        if not isinstance(val, list):
            raise ValidationError(f"Demo fixture field '{key}' must be a JSON array.")
        if len(val) > 500:
            raise ValidationError(f"Demo fixture field '{key}' exceeds max 500 entries.")

    if not processes and not network:
        raise ValidationError(
            "Demo fixture must include at least one entry in 'processes' or 'network_connections'."
        )

    return data


def compute_sha256(file_path: Path) -> str:
    """Compute SHA-256 hash of an existing file using streaming chunks."""
    hasher = hashlib.sha256()
    with open(file_path, "rb") as fh:
        while True:
            chunk = fh.read(Config.STREAM_CHUNK_SIZE)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest()


def compute_bytes_sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def verify_file_integrity(file_path: Path, expected_sha256: str) -> dict:
    """Verify that stored evidence matches its recorded SHA-256 hash."""
    if not file_path.exists() or not file_path.is_file():
        return {
            "status": "missing",
            "verified": False,
            "expected_sha256": expected_sha256,
            "actual_sha256": None,
            "message": "Evidence file is missing from quarantined storage.",
        }
    actual = compute_sha256(file_path)
    matched = actual.lower() == expected_sha256.lower()
    return {
        "status": "verified" if matched else "mismatch",
        "verified": matched,
        "expected_sha256": expected_sha256,
        "actual_sha256": actual,
        "message": (
            "SHA-256 hash matches recorded baseline. Evidence integrity confirmed."
            if matched
            else "ALERT: SHA-256 hash mismatch! Evidence file may have been altered."
        ),
    }


def safe_delete_evidence(file_path: Path) -> bool:
    """Remove a read-only evidence file safely during user-confirmed deletion."""
    if not file_path.exists():
        return False
    try:
        os.chmod(str(file_path), stat.S_IWRITE | stat.S_IREAD)
    except OSError:
        pass
    try:
        file_path.unlink()
        return True
    except OSError:
        return False


def format_bytes(size: int) -> str:
    if size < 1024:
        return f"{size} B"
    val = float(size)
    for unit in ("KB", "MB", "GB", "TB"):
        val /= 1024.0
        if val < 1024.0 or unit == "TB":
            return f"{val:.2f} {unit}"
    return f"{size} B"


_UUID_ID_RE = re.compile(r"^[A-Za-z0-9_-]{4,64}$")


def validate_identifier(value: str) -> str:
    if not value or not _UUID_ID_RE.match(value):
        raise ValidationError("Invalid identifier format.")
    return value
